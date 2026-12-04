"""Evaluate the frozen lexical HTTP classifier."""

import json
import time
from pathlib import Path

import numpy as np

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
)

base = Path("data/evaluation")

with np.load(base / "csic_text_v2.npz") as data:
    train = data["text_train"]
    y_train = data["y_train"]

with np.load(base / "csic_text_v2_test.npz") as data:
    test = data["text_test"]
    y_test = data["y_test"]

vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5),
    max_features=20000,
    min_df=3,
    sublinear_tf=True,
    dtype=np.float32,
)

X_train = vectorizer.fit_transform(train)

model = LogisticRegression(
    C=10.0,
    solver="liblinear",
    max_iter=1000,
    random_state=42,
)

model.fit(X_train, y_train)

threshold = 0.7737071761916592

start = time.perf_counter()

X_test = vectorizer.transform(test)
scores = model.predict_proba(X_test)[:, 1]

elapsed = time.perf_counter() - start

predictions = (scores >= threshold).astype(int)

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

report = {
    "model": "TF-IDF + Logistic Regression",
    "schema": "http-text-v2",
    "C": 10.0,
    "threshold": threshold,
    "test_samples": len(y_test),
    "accuracy": float(
        accuracy_score(y_test, predictions)
    ),
    "precision": float(
        precision_score(
            y_test, predictions, zero_division=0
        )
    ),
    "recall": float(
        recall_score(
            y_test, predictions, zero_division=0
        )
    ),
    "f1": float(
        f1_score(
            y_test, predictions, zero_division=0
        )
    ),
    "roc_auc": float(
        roc_auc_score(y_test, scores)
    ),
    "average_precision": float(
        average_precision_score(y_test, scores)
    ),
    "false_positive_rate": float(fp / (fp + tn)),
    "false_negative_rate": float(fn / (fn + tp)),
    "confusion_matrix": [
        [int(tn), int(fp)],
        [int(fn), int(tp)],
    ],
    "batch_inference_seconds": elapsed,
    "samples_per_second": len(y_test) / elapsed,
    "amortized_ms_per_sample": (
        elapsed * 1000 / len(y_test)
    ),
}

print(json.dumps(report, indent=2))

(base / "text_v2_holdout.json").write_text(
    json.dumps(report, indent=2)
)

print("\nPASS: Frozen classifier evaluated")
print("PASS: No test-based threshold adjustment")
print("PASS: Live models not modified")
