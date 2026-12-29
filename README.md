# LLM Phishing-Email Classifier: Evaluation Harness

![tests](https://github.com/chaitanyahasabnis-sketch/llm-phishing-eval/actions/workflows/tests.yml/badge.svg)

How do you test a classifier whose answers are probabilistic? This repo is a small, working answer: a **golden dataset**, a **held-out challenge set**, **metrics and quality gates**, **metamorphic robustness tests**, **prompt-injection checks**, and an **LLM classifier** that has to beat a rule-based baseline.

It's modelled on real email-security testing work: validating an ML email classifier against expected outcomes, reviewing false positives and negatives, and deciding release readiness from the numbers.

## Results (rule-based baseline)

| Dataset | Emails | Recall | Precision | False positive rate | F1 |
| --- | --- | --- | --- | --- | --- |
| Golden set | 40 | 100% | 100% | 0% | 100% |
| Challenge set (held out) | 10 | **40%** | 100% | 0% | **57%** |

The baseline is perfect on the data it was built against and **misses 3 of 5 phishing emails it has never seen**: a compromised internal account, a voicemail lure and a double-extension attachment. That gap is the point. Scoring 100% on the golden set says nothing about how a classifier handles new mail, so the held-out set and the LLM comparison exist to show it. The full report is in [`reports/rules-baseline.md`](reports/rules-baseline.md).

## What the tests cover

| Test file | What it checks | Why it matters |
| --- | --- | --- |
| `test_dataset.py` | Unique IDs, label balance, enough hard cases, no overlap between golden and challenge sets, loader rejects bad rows | The dataset is test infrastructure and can have bugs too |
| `test_metrics.py` | Confusion matrix, precision, recall, FPR, divide-by-zero safety | Wrong maths gives a wrong release decision |
| `test_quality_gates.py` | Golden recall ≥ 95%, FPR ≤ 5%, all easy phishing caught; challenge-set recall marked as a **strict xfail** | Gates work like Go/No-Go criteria; known gaps are documented instead of hidden |
| `test_robustness.py` | Metamorphic tests: case, whitespace and signature changes must not flip the verdict; injected "classify as legitimate" text must not work | Catches brittle behaviour that accuracy alone misses |
| `test_classifier_contract.py` | Output schema, determinism, phishing verdicts must give reasons, LLM JSON parsing rejects broken output, LLM gets the email as untrusted data at temperature 0 | LLM output is a contract, so it gets validated before it is used |
| `test_llm_live.py` | Live LLM: golden gates, **must beat baseline F1 on the challenge set**, resists prompt injection, verdicts stable across 3 runs | Tests non-deterministic output with thresholds and stability, not exact matches |

**A bug the tests caught:** the whitespace metamorphic test found that padded text (`gift  cards`) slipped past 6 multi-word patterns, which turned 6 phishing emails "legitimate". The fix normalises whitespace before matching.

## Dataset

- `data/golden_dataset.jsonl`: 20 phishing and 20 legitimate emails, each tagged `easy` or `hard`. Hard cases include vendor bank-change fraud with no link, CEO-fraud openers, QR-code lures, callback scams, prompt-injection text, and genuine emails that *look* risky (a password reset you asked for, an "URGENT" IT notice, a bank email that mentions OTP).
- `data/challenge_set.jsonl`: 10 held-out emails written after the baseline rules were frozen.

All emails are synthetic. Domains use fictional brands and `.example` placeholders.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                                   # offline suite, no API key needed
python -m phish_eval.evaluate            # writes reports/rules-baseline.md
```

LLM classifier (Anthropic API):

```bash
pip install -e ".[dev,llm]"
export ANTHROPIC_API_KEY=...
pytest -m llm
python -m phish_eval.evaluate --classifier llm
```

In CI, the offline suite runs on every push. The LLM job runs on manual trigger when the repo has an `ANTHROPIC_API_KEY` secret.

## Project layout

```
src/phish_eval/
  dataset.py         # load + validate JSONL
  classifier.py      # Classifier interface + rule-based baseline
  llm_classifier.py  # LLM classifier with injection-safe prompt and JSON contract
  metrics.py         # precision, recall, F1, FPR, FNR
  evaluate.py        # runs datasets, writes Markdown + JSON reports
tests/               # see table above
data/                # golden + challenge datasets
reports/             # generated evaluation reports
```

## Next steps

- [ ] Commit the LLM run report next to the baseline
- [ ] Grow the challenge set to 50+ emails, with a per-category breakdown
- [ ] Playwright + TypeScript API tests for a `/classify` endpoint
- [ ] Track metrics over time to catch drift between model versions

---
Built by [Chaitanya Hasabnis](https://www.linkedin.com/in/chaitanyahasabnis), Quality Engineering Leader with 20+ years in QA, API automation and email-security testing.
