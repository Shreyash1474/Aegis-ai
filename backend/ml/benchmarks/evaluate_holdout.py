"""Evaluate frozen candidate models on reserved holdout data."""

import json
import time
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
from app.core.detection.ensemble import (
    normalize_ae_score,
    normalize_if_score,
)

base = Path("data/evaluation")

with np.load(base / "csic_prepared.npz") as dataset:
    X = dataset["X_test"]
    y = dataset["y_test"]

engine = InferenceEngine(
    str(base / "candidate_models")
)

assert engine.is_loaded
assert len(X) == 3414

raw = {"ae": [], "rf": [], "if": []}

batch_size = 512

engine.predict(X[:32])

start = time.perf_counter()

for offset in range(0, len(X), batch_size):
    result = engine.predict(
        X[offset:offset + batch_size]
    )

    assert result is not None

    for name in raw:
        raw[name].extend(result[name])

elapsed = time.perf_counter() - start

ae = np.asarray([
    normalize_ae_score(v, engine.threshold)
    for v in raw["ae"]
])

rf = np.asarray(raw["rf"])

iso = np.asarray([
    normalize_if_score(v)
    for v in raw["if"]
])

ensemble = 0.4 * ae + 0.4 * rf + 0.2 * iso

models = {
    "autoencoder": ae,
    "random_forest": rf,
    "isolation_forest": iso,
    "ensemble": ensemble,
}

def evaluate(scores, threshold):
    predictions = (scores >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "threshold": float(threshold),
        "accuracy": float(
            accuracy_score(y, predictions)
        ),
        "precision": float(
            precision_score(
                y, predictions, zero_division=0
            )
        ),
        "recall": float(
            recall_score(
                y, predictions, zero_division=0
            )
        ),
        "f1": float(
            f1_score(
                y, predictions, zero_division=0
            )
        ),
        "roc_auc": float(
            roc_auc_score(y, scores)
        ),
        "average_precision": float(
            average_precision_score(y, scores)
        ),
        "false_positive_rate": float(
            fp / (fp + tn)
        ),
        "false_negative_rate": float(
            fn / (fn + tp)
        ),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
    }

validation = json.loads(
    (base / "candidate_validation.json").read_text()
)

report = {}
curves = {}

for name, scores in models.items():
    assert np.isfinite(scores).all()

    threshold = validation[name]["calibrated"]["threshold"]

    report[name] = {
        "default": evaluate(scores, 0.5),
        "calibrated": evaluate(scores, threshold),
    }

    fpr, tpr, _ = roc_curve(y, scores)

    curves[name] = {
        "false_positive_rate": fpr.tolist(),
        "true_positive_rate": tpr.tolist(),
    }

    print(f"\\n===== {name.upper()} =====")
    print(json.dumps(report[name], indent=2))

(base / "candidate_roc_curves.json").write_text(
    json.dumps(curves, indent=2)
)

report["performance"] = {
    "samples": len(X),
    "batch_size": batch_size,
    "inference_seconds": elapsed,
    "samples_per_second": len(X) / elapsed,
    "amortized_ms_per_sample": (
        elapsed * 1000 / len(X)
    ),
}

report["evaluation_partition"] = "test"

(base / "candidate_holdout.json").write_text(
    json.dumps(report, indent=2)
)

print("\n===== PERFORMANCE =====")
print(json.dumps(report["performance"], indent=2))

print("\nPASS: Final holdout evaluation completed")
print("PASS: Frozen validation thresholds applied")
print("PASS: No threshold optimization on test data")
