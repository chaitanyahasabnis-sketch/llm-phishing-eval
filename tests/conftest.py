import os
from pathlib import Path

import pytest

from phish_eval.classifier import RuleBasedClassifier
from phish_eval.dataset import load_dataset

DATA = Path(__file__).resolve().parents[1] / "data"


@pytest.fixture(scope="session")
def golden():
    return load_dataset(DATA / "golden_dataset.jsonl")


@pytest.fixture(scope="session")
def challenge():
    return load_dataset(DATA / "challenge_set.jsonl")


@pytest.fixture(scope="session")
def baseline():
    return RuleBasedClassifier()


@pytest.fixture(scope="session")
def llm():
    if not os.environ.get("ANTHROPIC_API_KEY"):
        pytest.skip("ANTHROPIC_API_KEY not set")
    pytest.importorskip("anthropic")
    from phish_eval.llm_classifier import LLMClassifier

    return LLMClassifier()
