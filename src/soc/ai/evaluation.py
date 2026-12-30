"""Accuracy evaluation on labelled synthetic data.

Each labelled case says whether the correct answer is "alert" (the
events really show the simulated problem) or "no_alert" (normal
activity). Predictions come from the rule-based analyser or, later, a
local model. The metrics show what was caught, what was missed and
how many false alerts were raised. These numbers describe synthetic
test data only; they are not a claim about real attack detection.
"""

from __future__ import annotations

LABELS = ("alert", "no_alert")


def evaluate_predictions(cases: list[dict]) -> dict:
    """Score predictions against labels.

    Each case: {"case_id": str, "label": "alert"|"no_alert",
    "prediction": "alert"|"no_alert"}.
    Returns counts plus precision and recall (None when undefined,
    for example when nothing was predicted as an alert).
    """
    true_positive = false_positive = false_negative = true_negative = 0
    for case in cases:
        label = case.get("label")
        prediction = case.get("prediction")
        if label not in LABELS or prediction not in LABELS:
            raise ValueError(
                f"case {case.get('case_id')!r}: label and prediction must "
                f"each be one of {', '.join(LABELS)}"
            )
        if label == "alert" and prediction == "alert":
            true_positive += 1
        elif label == "no_alert" and prediction == "alert":
            false_positive += 1
        elif label == "alert" and prediction == "no_alert":
            false_negative += 1
        else:
            true_negative += 1
    predicted_alerts = true_positive + false_positive
    actual_alerts = true_positive + false_negative
    return {
        "cases": len(cases),
        "true_positives": true_positive,
        "false_alerts": false_positive,
        "missed_alerts": false_negative,
        "true_negatives": true_negative,
        "precision": (
            true_positive / predicted_alerts if predicted_alerts else None
        ),
        "recall": true_positive / actual_alerts if actual_alerts else None,
    }
