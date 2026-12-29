"""Classification metrics, with 'phishing' as the positive class."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Metrics:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def accuracy(self) -> float:
        return _ratio(self.tp + self.tn, self.total)

    @property
    def precision(self) -> float:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float:
        """Share of phishing emails caught (detection rate)."""
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return _ratio(2 * p * r, p + r)

    @property
    def false_positive_rate(self) -> float:
        """Share of legitimate emails wrongly flagged."""
        return _ratio(self.fp, self.fp + self.tn)

    @property
    def false_negative_rate(self) -> float:
        """Share of phishing emails missed."""
        return _ratio(self.fn, self.fn + self.tp)

    def as_dict(self) -> dict:
        d = asdict(self)
        for name in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"):
            d[name] = round(getattr(self, name), 4)
        return d


def _ratio(num: float, den: float) -> float:
    return num / den if den else 0.0


def compute_metrics(expected: list[str], predicted: list[str], positive: str = "phishing") -> Metrics:
    if len(expected) != len(predicted):
        raise ValueError("expected and predicted must be the same length")
    tp = fp = tn = fn = 0
    for e, p in zip(expected, predicted):
        if p == positive and e == positive:
            tp += 1
        elif p == positive:
            fp += 1
        elif e == positive:
            fn += 1
        else:
            tn += 1
    return Metrics(tp=tp, fp=fp, tn=tn, fn=fn)
