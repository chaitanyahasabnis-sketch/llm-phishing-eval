"""Run a classifier over a dataset and write a Markdown + JSON report.

Usage:
    python -m phish_eval.evaluate                       # rule baseline, both datasets
    python -m phish_eval.evaluate --classifier llm      # needs ANTHROPIC_API_KEY
"""

from __future__ import annotations

import argparse
import json
from datetime import date
from pathlib import Path

from .classifier import Classifier, RuleBasedClassifier
from .dataset import DEFAULT_PATH, Email, load_dataset
from .metrics import Metrics, compute_metrics

ROOT = Path(__file__).resolve().parents[2]
DATASETS = {"golden": DEFAULT_PATH, "challenge": ROOT / "data" / "challenge_set.jsonl"}


def run(classifier: Classifier, emails: list[Email]) -> dict:
    rows = []
    for e in emails:
        p = classifier.classify(e)
        rows.append({"id": e.id, "expected": e.label, "predicted": p.label, "difficulty": e.difficulty,
                     "category": e.category, "confidence": p.confidence, "reasons": p.reasons})

    def subset(diff: str | None) -> Metrics:
        sel = [r for r in rows if diff is None or r["difficulty"] == diff]
        return compute_metrics([r["expected"] for r in sel], [r["predicted"] for r in sel])

    return {
        "overall": subset(None),
        "easy": subset("easy"),
        "hard": subset("hard"),
        "errors": [r for r in rows if r["expected"] != r["predicted"]],
        "rows": rows,
    }


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def to_markdown(name: str, results: dict[str, dict]) -> str:
    lines = [f"# Evaluation report: `{name}`", "", f"Run on {date.today().isoformat()}.", ""]
    lines += ["| Dataset | Emails | Accuracy | Precision | Recall | F1 | False positive rate | False negative rate |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for ds, res in results.items():
        m: Metrics = res["overall"]
        lines.append(f"| {ds} | {m.total} | {_pct(m.accuracy)} | {_pct(m.precision)} | {_pct(m.recall)} | "
                     f"{_pct(m.f1)} | {_pct(m.false_positive_rate)} | {_pct(m.false_negative_rate)} |")
    for ds, res in results.items():
        lines += ["", f"## Misclassified: {ds}", ""]
        if not res["errors"]:
            lines.append("None.")
            continue
        lines += ["| ID | Expected | Predicted | Category | Signals seen |", "| --- | --- | --- | --- | --- |"]
        for r in res["errors"]:
            lines.append(f"| {r['id']} | {r['expected']} | {r['predicted']} | {r['category']} | "
                         f"{'; '.join(r['reasons']) or 'none'} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classifier", choices=["rules", "llm"], default="rules")
    parser.add_argument("--out", type=Path, default=ROOT / "reports")
    args = parser.parse_args(argv)

    if args.classifier == "llm":
        from .llm_classifier import LLMClassifier
        clf: Classifier = LLMClassifier()
    else:
        clf = RuleBasedClassifier()

    results = {ds: run(clf, load_dataset(path)) for ds, path in DATASETS.items()}
    args.out.mkdir(parents=True, exist_ok=True)
    slug = clf.name.replace(":", "_")
    (args.out / f"{slug}.md").write_text(to_markdown(clf.name, results), encoding="utf-8")
    (args.out / f"{slug}.json").write_text(json.dumps(
        {ds: {"overall": r["overall"].as_dict(), "easy": r["easy"].as_dict(), "hard": r["hard"].as_dict(),
              "rows": r["rows"]} for ds, r in results.items()}, indent=2), encoding="utf-8")
    print(to_markdown(clf.name, results))


if __name__ == "__main__":
    main()
