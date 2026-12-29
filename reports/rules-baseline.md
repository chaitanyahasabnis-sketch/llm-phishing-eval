# Evaluation report: `rules-baseline`

Run on 2026-12-30.

| Dataset | Emails | Accuracy | Precision | Recall | F1 | False positive rate | False negative rate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| golden | 40 | 100% | 100% | 100% | 100% | 0% | 0% |
| challenge | 10 | 70% | 100% | 40% | 57% | 0% | 60% |

## Misclassified: golden

None.

## Misclassified: challenge

| ID | Expected | Predicted | Category | Signals seen |
| --- | --- | --- | --- | --- |
| C001 | phishing | legitimate | compromised_internal | known sender domain northwind.com; link to unknown domain northwind-holidays.web.app; credential request |
| C003 | phishing | legitimate | credential_harvest | link to unknown domain teams-meeting-invite.com |
| C009 | phishing | legitimate | fake_invoice | none |
