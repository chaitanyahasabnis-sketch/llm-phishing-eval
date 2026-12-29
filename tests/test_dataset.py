"""The golden dataset is test infrastructure, so it gets tested too."""

import json

import pytest

from phish_eval.dataset import load_dataset


@pytest.mark.parametrize("name", ["golden", "challenge"])
def test_ids_are_unique(request, name):
    emails = request.getfixturevalue(name)
    ids = [e.id for e in emails]
    assert len(ids) == len(set(ids))


def test_golden_is_balanced(golden):
    phishing = sum(e.label == "phishing" for e in golden)
    assert 0.4 <= phishing / len(golden) <= 0.6


def test_golden_has_hard_cases_for_both_labels(golden):
    for label in ("phishing", "legitimate"):
        hard = [e for e in golden if e.label == label and e.difficulty == "hard"]
        assert len(hard) >= 5, f"need at least 5 hard {label} examples"


def test_no_overlap_between_golden_and_challenge(golden, challenge):
    golden_text = {(e.sender, e.subject) for e in golden}
    assert not any((e.sender, e.subject) in golden_text for e in challenge)


def test_loader_rejects_bad_label(tmp_path):
    row = {"id": "X", "label": "spam", "category": "c", "difficulty": "easy",
           "sender": "a@b.com", "subject": "s", "body": "b", "notes": ""}
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps(row))
    with pytest.raises(ValueError, match="bad label"):
        load_dataset(path)


def test_loader_rejects_missing_field(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps({"id": "X", "label": "phishing"}))
    with pytest.raises(ValueError, match="missing fields"):
        load_dataset(path)
