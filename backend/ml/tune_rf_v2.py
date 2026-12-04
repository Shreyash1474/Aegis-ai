"""Controlled Random Forest optimization for HTTP V2."""

import json
import time
from pathlib import Path

import numpy as np

from sklearn.ensemble import RandomForestClassifier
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

with np.load(base / "csic_prepared_v2.npz") as data:
    X_train = data["X_train"]
    y_train = data["y_train"]
    X_val = data["X_val"]
    y_val = data["y_val"]

configs = [
    {
        "n_estimators": trees,
        "max_depth": depth,
        "min_samples_leaf": leaf,
    }
    for trees in [100, 200]
    for depth, leaf in [
        (12, 2),
        (20, 2),
        (None, 1),
    ]
]

results = []

for number, config in enumerate(configs, 1):

    print(f"\n===== CONFIGURATION {number}/6 =====")
    print(config, flush=True)

    model = RandomForestClassifier(
        **config,
        class_weight="balanced",
        random_state=42,
        n_jobs=2,
    )

    start = time.perf_counter()

    model.fit(X_train, y_train)

    training_seconds = time.perf_counter() - start

    scores = model.predict_proba(X_val)[:, 1]

    predictions = (scores >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val, predictions, labels=[0, 1]
    ).ravel()

    result = {
        "configuration": config,
        "accuracy": float(
            accuracy_score(y_val, predictions)
        ),
        "precision": float(
            precision_score(
                y_val, predictions, zero_division=0
            )
        ),
        "recall": float(
            recall_score(y_val, predictions)
        ),
        "f1": float(
            f1_score(y_val, predictions)
        ),
        "roc_auc": float(
            roc_auc_score(y_val, scores)
        ),
        "average_precision": float(
            average_precision_score(y_val, scores)
        ),
        "false_positive_rate": float(
            fp / (fp + tn)
        ),
        "training_seconds": training_seconds,
        "total_tree_nodes": sum(
            tree.tree_.node_count
            for tree in model.estimators_
        ),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
    }

    results.append(result)

    print(json.dumps(result, indent=2), flush=True)

    del model

ranked = sorted(
    results,
    key=lambda item: (
        item["average_precision"],
        item["f1"],
    ),
    reverse=True,
)

report = {
    "schema": "http-content-v2",
    "training_samples": len(X_train),
    "validation_samples": len(X_val),
    "threshold": 0.5,
    "configurations": ranked,
    "highest_average_precision": ranked[0],
}

(base / "rf_v2_tuning.json").write_text(
    json.dumps(report, indent=2)
)

print("\n===== TOP CONFIGURATION BY AP =====")
print(json.dumps(ranked[0], indent=2))

print("\nPASS: Six configurations evaluated")
print("PASS: Test partition not evaluated")
print("PASS: Live models not modified")
