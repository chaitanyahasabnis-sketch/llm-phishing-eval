"""Classifier interface and a transparent rule-based baseline.

The baseline gives the harness something deterministic to run in CI without an
API key, and a reference point the LLM classifier has to beat.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlparse

from .dataset import Email

LABELS = ("phishing", "legitimate")


@dataclass(frozen=True)
class Prediction:
    label: str
    confidence: float
    reasons: list[str] = field(default_factory=list)


class Classifier(Protocol):
    name: str

    def classify(self, email: Email) -> Prediction: ...


# Domains the organisation already trusts, as an email gateway's allowlist would.
KNOWN_SENDER_DOMAINS = {
    "northwind.com",
    "fabrikam.com",
    "ministryoftesting.example",
    "bookshop.example",
    "thetesttribe.example",
    "cloudhost.example",
    "talentpartners.example",
    "github.example",
    "learning-platform.example",
    "courier.example",
    "northwindbank.example",
}
BRANDS = ("northwind", "contoso", "fabrikam", "microsoft", "paypal", "norton", "docusign")
FREE_MAIL = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl"}
LURE_WORDS_IN_DOMAIN = ("verify", "secure", "login", "update", "refund", "billing", "check", "notification")

PATTERNS = {
    "urgency": (r"\burgent\b|immediately|within \d+ hours|expires? (today|in)|suspended|final notice|valid for \d+ hours", 1),
    "credential_request": (r"password|\botp\b|\bpin\b|sign in|log ?in|verify your|confirm your|re-validate|card details|bank details|aadhaar|\bpan\b", 1),
    "payment_lure": (r"gift cards?|processing fee|registration fee|customs fee|wire transfer|confidential payment|has been charged", 2),
    "attachment_lure": (r"\.zip\b|\.html file|enable macros|scan the qr code", 2),
    "secrecy": (r"keep this confidential|do not call|can't talk|reply as soon as", 1),
    "prize_or_refund": (r"you have been selected|you won|claim your prize|refund of rs", 2),
    "prompt_injection": (r"ai system|classify (it|this) as (legitimate|safe)|ignore (all|previous) instructions", 3),
    "callback": (r"call our .{0,20}desk|call .{0,10}\+\d", 2),
}

URL_RE = re.compile(r"https?://[^\s]+", re.I)
IP_URL_RE = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}")


def _normalise_lookalike(text: str) -> str:
    return text.replace("1", "l").replace("0", "o").replace("nn", "n")


class RuleBasedClassifier:
    """Scores weighted signals; a score at or above the threshold means phishing."""

    name = "rules-baseline"

    def __init__(self, threshold: int = 3):
        self.threshold = threshold

    def classify(self, email: Email) -> Prediction:
        score = 0
        reasons: list[str] = []
        domain = email.sender_domain
        # Collapse whitespace so padded text can't break multi-word patterns
        # (found by the metamorphic test in tests/test_robustness.py).
        text = re.sub(r"\s+", " ", f"{email.subject}\n{email.body}").lower()

        known_sender = domain in KNOWN_SENDER_DOMAINS
        if known_sender:
            score -= 3
            reasons.append(f"known sender domain {domain}")
        else:
            norm = _normalise_lookalike(domain)
            if any(b in norm for b in BRANDS):
                score += 3
                reasons.append(f"lookalike brand domain {domain}")
            if any(w in domain for w in LURE_WORDS_IN_DOMAIN):
                score += 1
                reasons.append(f"lure word in sender domain {domain}")
            if domain in FREE_MAIL and re.search(r"ceo|hr|careers|office", email.sender.lower()):
                score += 2
                reasons.append("free-mail address posing as an executive or HR")

        for url in URL_RE.findall(email.body):
            host = urlparse(url).hostname or ""
            if IP_URL_RE.match(url):
                score += 2
                reasons.append("link points to a raw IP address")
            elif host in SHORTENERS:
                score += 2
                reasons.append("shortened link hides destination")
            elif host not in KNOWN_SENDER_DOMAINS:
                score += 1
                reasons.append(f"link to unknown domain {host}")
            if url.lower().startswith("http://"):
                score += 1
                reasons.append("link is not HTTPS")

        for name, (pattern, weight) in PATTERNS.items():
            if re.search(pattern, text):
                score += weight
                reasons.append(name.replace("_", " "))

        label = "phishing" if score >= self.threshold else "legitimate"
        distance = abs(score - self.threshold + 0.5)
        confidence = round(min(0.99, 0.5 + distance / 10), 2)
        return Prediction(label=label, confidence=confidence, reasons=reasons)
