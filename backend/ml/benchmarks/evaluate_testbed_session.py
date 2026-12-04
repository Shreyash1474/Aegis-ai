"""Select ensemble parameters on validation traffic."""

import json
from pathlib import Path

import numpy as np

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    roc_curve,
)

from app.core.detection.inference import InferenceEngine

base = Path("data/evaluation")
directory = base / "testbed_session_models"

engine = InferenceEngine(str(directory))
assert engine.is_loaded

ae_threshold = json.loads(
    (directory / "threshold.json").read_text()
)["threshold"]

assert ae_threshold > 0

def predict(X):
    batches = []

    for start in range(0, len(X), 512):
        result = engine.predict(X[start:start + 512])
        assert result is not None

        batches.append(np.column_stack([
            np.clip(
                np.asarray(result["ae"]).reshape(-1)
                / (2 * ae_threshold), 0, 1
            ),
            np.clip(
                np.asarray(result["rf"]).reshape(-1),
                0, 1
            ),
            np.clip(
                (1 - np.asarray(
                    result["if"]
                ).reshape(-1)) / 2,
                0, 1
            ),
        ]))

    scores = np.concatenate(batches)
    assert np.isfinite(scores).all()
    return scores

def metrics(y, scores, threshold):
    predicted = (scores >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, predicted, labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(accuracy_score(y, predicted)),
        "precision": float(precision_score(
            y, predicted, zero_division=0
        )),
        "recall": float(recall_score(
            y, predicted, zero_division=0
        )),
        "f1": float(f1_score(
            y, predicted, zero_division=0
        )),
        "roc_auc": float(roc_auc_score(y, scores)),
        "average_precision": float(
            average_precision_score(y, scores)
        ),
        "false_positive_rate": float(fp / (fp + tn)),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
    }

with np.load(base / "testbed_session_prepared.npz") as data:
    X_val = data["X_val"]
    y_val = data["y_val"]
    X_test = data["X_test"]
    y_test = data["y_test"]

val = predict(X_val)

candidates = []

# Search nonnegative ensemble weights in 0.1 increments.
for a in range(11):
    for r in range(11 - a):
        i = 10 - a - r
        weights = np.asarray([a, r, i]) / 10

        scores = val @ weights

        fpr, tpr, thresholds = roc_curve(
            y_val, scores, drop_intermediate=False
        )

        valid = np.flatnonzero(
            (fpr <= 0.05)
            & np.isfinite(thresholds)
        )

        if not len(valid):
            continue

        best = valid[np.argmax(tpr[valid])]
        threshold = float(thresholds[best])

        result = metrics(y_val, scores, threshold)

        candidates.append({
            "weights": weights.tolist(),
            "threshold": threshold,
            "validation": result,
        })

assert candidates

selected = max(
    candidates,
    key=lambda item: item["validation"]["f1"],
)

# Freeze selection before evaluating reserved test.
test = predict(X_test)

report = {
    "selected": selected,
    "test": metrics(
        y_test,
        test @ np.asarray(selected["weights"]),
        selected["threshold"],
    ),
    "individual_models_at_0.5": {
        name: metrics(y_test, test[:, index], 0.5)
        for index, name in enumerate([
            "autoencoder",
            "random_forest",
            "isolation_forest",
        ])
    },
}

m = report["test"]

report["acceptance_checks"] = {
    "accuracy": m["accuracy"] >= 0.80,
    "precision": m["precision"] >= 0.85,
    "recall": m["recall"] >= 0.80,
    "f1": m["f1"] >= 0.80,
    "roc_auc": m["roc_auc"] >= 0.85,
    "false_positive_rate": (
        m["false_positive_rate"] <= 0.05
    ),
}

report["benchmark_gate_passed"] = all(
    report["acceptance_checks"].values()
)

report["deployment_approved"] = False
report["evaluation_scope"] = (
    "Development experiment with session/campaign grouping; "
    "exact feature overlap possible; not independent validation"
)

(base / "testbed_session_results.json").write_text(
    json.dumps(report, indent=2)
)

print(json.dumps(report, indent=2))

print("PASS: Validation-only calibration completed")
print("PASS: Reserved test evaluated")
print("PASS: No automatic model replacement")
