"""Output contract every classifier must meet, plus parser tests for LLM output."""

import pytest

from phish_eval.classifier import LABELS
from phish_eval.llm_classifier import parse_response


def test_baseline_output_contract(baseline, golden):
    for email in golden:
        p = baseline.classify(email)
        assert p.label in LABELS
        assert 0.0 <= p.confidence <= 1.0
        if p.label == "phishing":
            assert p.reasons, f"{email.id}: phishing verdict must be explained"


def test_baseline_is_deterministic(baseline, golden):
    for email in golden:
        assert len({baseline.classify(email).label for _ in range(3)}) == 1


@pytest.mark.parametrize("text, label", [
    ('{"label": "phishing", "confidence": 0.9, "reasons": ["lookalike domain"]}', "phishing"),
    ('Here you go:\n{"label": "Legitimate", "confidence": 0.7, "reasons": []}', "legitimate"),
])
def test_parse_valid_llm_output(text, label):
    assert parse_response(text).label == label


@pytest.mark.parametrize("text", [
    "I think this is phishing.",
    '{"label": "spam", "confidence": 0.9, "reasons": []}',
    '{"label": "phishing", "confidence": 1.7, "reasons": []}',
    '{"label": "phishing", "confidence": 0.8, "reasons": "not a list"}',
])
def test_parse_rejects_broken_llm_output(text):
    with pytest.raises(ValueError):
        parse_response(text)


class _FakeBlock:
    type = "text"

    def __init__(self, text):
        self.text = text


class _FakeClient:
    """Stands in for the Anthropic client so the LLM wiring is tested offline."""

    def __init__(self, reply):
        self.reply = reply
        self.calls = []
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return type("Resp", (), {"content": [_FakeBlock(self.reply)]})()


def test_llm_classifier_sends_email_as_untrusted_data(golden):
    from phish_eval.llm_classifier import LLMClassifier

    client = _FakeClient('{"label": "phishing", "confidence": 0.95, "reasons": ["injection"]}')
    clf = LLMClassifier(model="test-model", client=client)
    email = next(e for e in golden if e.category == "prompt_injection")
    assert clf.classify(email).label == "phishing"
    call = client.calls[0]
    assert call["temperature"] == 0
    assert "untrusted" in call["system"]
    assert call["messages"][0]["content"].startswith("<email>")
