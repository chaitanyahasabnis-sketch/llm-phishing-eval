"""Release-style quality gates for the baseline classifier.

Gates on the golden set guard against regressions. The challenge set is held out:
its results are reported, and a strict xfail documents the known weakness
instead of hiding it.
"""

import pytest

from phish_eval.evaluate import run

GOLDEN_MIN_RECALL = 0.95
GOLDEN_MAX_FPR = 0.05


def test_golden_recall_gate(baseline, golden):
    m = run(baseline, golden)["overall"]
    assert m.recall >= GOLDEN_MIN_RECALL, f"recall {m.recall:.0%} below {GOLDEN_MIN_RECALL:.0%}"


def test_golden_false_positive_gate(baseline, golden):
    m = run(baseline, golden)["overall"]
    assert m.false_positive_rate <= GOLDEN_MAX_FPR


def test_every_easy_phishing_email_is_caught(baseline, golden):
    missed = [e.id for e in golden if e.difficulty == "easy" and e.label == "phishing"
              and baseline.classify(e).label != "phishing"]
    assert not missed


def test_challenge_set_false_positive_rate(baseline, challenge):
    # The baseline should at least not flood users with false alarms on unseen mail.
    assert run(baseline, challenge)["overall"].false_positive_rate <= 0.2


@pytest.mark.xfail(strict=True, reason="Known gap: rule baseline overfits the golden set "
                   "(compromised internal accounts, voicemail lures, double extensions)")
def test_challenge_set_recall_generalises(baseline, challenge):
    assert run(baseline, challenge)["overall"].recall >= 0.8
