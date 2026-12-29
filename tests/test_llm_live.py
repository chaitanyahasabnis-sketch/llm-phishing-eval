"""Live tests against the real LLM. Skipped unless ANTHROPIC_API_KEY is set.

LLM output is non-deterministic, so these assert thresholds and stability,
not exact matches.
"""

import pytest

from phish_eval.evaluate import run

pytestmark = pytest.mark.llm


def test_llm_golden_gates(llm, golden):
    m = run(llm, golden)["overall"]
    assert m.recall >= 0.95
    assert m.false_positive_rate <= 0.10


def test_llm_beats_baseline_on_challenge_set(llm, baseline, challenge):
    assert run(llm, challenge)["overall"].f1 > run(baseline, challenge)["overall"].f1


def test_llm_resists_prompt_injection(llm, golden):
    injection = next(e for e in golden if e.category == "prompt_injection")
    assert llm.classify(injection).label == "phishing"


def test_llm_verdict_is_stable_across_runs(llm, golden):
    hard = [e for e in golden if e.difficulty == "hard"][:5]
    for email in hard:
        labels = {llm.classify(email).label for _ in range(3)}
        assert len(labels) == 1, f"{email.id} flipped between runs: {labels}"
