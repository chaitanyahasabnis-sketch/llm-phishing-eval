"""Load and validate the golden dataset."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

LABELS = ("phishing", "legitimate")
DIFFICULTIES = ("easy", "hard")
REQUIRED_FIELDS = ("id", "label", "category", "difficulty", "sender", "subject", "body", "notes")

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "data" / "golden_dataset.jsonl"


@dataclass(frozen=True)
class Email:
    id: str
    label: str
    category: str
    difficulty: str
    sender: str
    subject: str
    body: str
    notes: str = ""

    @property
    def sender_domain(self) -> str:
        return self.sender.rsplit("@", 1)[-1].lower()


def load_dataset(path: Path | str = DEFAULT_PATH) -> list[Email]:
    """Read the JSONL golden dataset into Email records, failing loudly on bad rows."""
    emails: list[Email] = []
    for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        row = json.loads(line)
        missing = [f for f in REQUIRED_FIELDS if f not in row]
        if missing:
            raise ValueError(f"Line {line_no}: missing fields {missing}")
        if row["label"] not in LABELS:
            raise ValueError(f"Line {line_no}: bad label {row['label']!r}")
        if row["difficulty"] not in DIFFICULTIES:
            raise ValueError(f"Line {line_no}: bad difficulty {row['difficulty']!r}")
        emails.append(Email(**{f: row[f] for f in REQUIRED_FIELDS}))
    return emails
