"""Evaluate lexical HTTP classification."""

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
    roc_curve,
)

base = Path("data/evaluation")

with np.load(base / "csic_text_v2.npz") as data:
    train = data["text_train"]
    y_train = data["y_train"]
    val = data["text_val"]
    y_val = data["y_val"]

vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(2, 5),
    max_features=20000,
    min_df=3,
    sublinear_tf=True,
    dtype=np.float32,
)

start = time.perf_counter()

X_train = vectorizer.fit_transform(train)
X_val = vectorizer.transform(val)

print("Training matrix:", X_train.shape)
print("Validation matrix:", X_val.shape)
print("Vocabulary:", len(vectorizer.vocabulary_))
print("Vectorization seconds:",
      time.perf_counter() - start)

results = []

for c in [0.1, 1.0, 10.0]:

    print(f"\n===== LOGISTIC REGRESSION C={c} =====")

    model = LogisticRegression(
        C=c,
        solver="liblinear",
        max_iter=1000,
        random_state=42,
    )

    start = time.perf_counter()
    model.fit(X_train, y_train)
    elapsed = time.perf_counter() - start

    scores = model.predict_proba(X_val)[:, 1]

    fpr, tpr, thresholds = roc_curve(y_val, scores)

    eligible = np.flatnonzero(
        (fpr <= 0.05) & np.isfinite(thresholds)
    )

    selected = []

    if len(eligible):
        best = eligible[np.argmax(tpr[eligible])]
        selected.append(float(thresholds[best]))

    result = {
        "C": c,
        "training_seconds": elapsed,
        "roc_auc": float(
            roc_auc_score(y_val, scores)
        ),
        "average_precision": float(
            average_precision_score(y_val, scores)
        ),
        "operating_points": [],
    }

    for threshold in sorted(set(
        [0.5, 0.7, 0.9] + selected
    )):
        pred = (scores >= threshold).astype(int)

        tn, fp, fn, tp = confusion_matrix(
            y_val, pred, labels=[0, 1]
        ).ravel()

        result["operating_points"].append({
            "threshold": threshold,
            "accuracy": float(
                accuracy_score(y_val, pred)
            ),
            "precision": float(
                precision_score(
                    y_val, pred, zero_division=0
                )
            ),
            "recall": float(
                recall_score(
                    y_val, pred, zero_division=0
                )
            ),
            "f1": float(
                f1_score(
                    y_val, pred, zero_division=0
                )
            ),
            "false_positive_rate": float(
                fp / (fp + tn)
            ),
        })

    results.append(result)

    print(json.dumps(result, indent=2), flush=True)

(base / "text_v2_tuning.json").write_text(
    json.dumps(results, indent=2)
)

print("\nPASS: Three text classifiers evaluated")
print("PASS: Vocabulary fitted on training data only")
print("PASS: Live models not modified")
