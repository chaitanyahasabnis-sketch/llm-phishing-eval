import pytest

from phish_eval.metrics import compute_metrics


def test_confusion_matrix_counts():
    expected = ["phishing", "phishing", "phishing", "legitimate", "legitimate"]
    predicted = ["phishing", "phishing", "legitimate", "phishing", "legitimate"]
    m = compute_metrics(expected, predicted)
    assert (m.tp, m.fn, m.fp, m.tn) == (2, 1, 1, 1)
    assert m.recall == pytest.approx(2 / 3)
    assert m.precision == pytest.approx(2 / 3)
    assert m.false_positive_rate == pytest.approx(1 / 2)
    assert m.accuracy == pytest.approx(3 / 5)


def test_no_positive_predictions_does_not_divide_by_zero():
    m = compute_metrics(["legitimate", "phishing"], ["legitimate", "legitimate"])
    assert m.precision == 0.0
    assert m.f1 == 0.0
    assert m.false_negative_rate == 1.0


def test_length_mismatch_raises():
    with pytest.raises(ValueError):
        compute_metrics(["phishing"], [])
