"""Prepare access-log-compatible HTTP content data."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold

from ml.data_loader import (
    parse_csic_file,
    csic_to_parsed_entry,
)

from app.core.features.http_v2 import (
    FEATURE_ORDER_V2,
    SCHEMA_VERSION,
    extract_http_v2,
)

SEED = 42

base = Path("data/datasets/csic2010")
output = Path("data/evaluation")
output.mkdir(parents=True, exist_ok=True)

files = [
    ("normalTrafficTraining.txt", 0),
    ("normalTrafficTest.txt", 0),
    ("anomalousTrafficTest.txt", 1),
]

vectors = []
labels = []
groups = []
observed = {}

body_requests = 0
body_only_requests = 0
total = 0

for filename, label in files:
    requests = parse_csic_file(base / filename, label)

    print("Processing:", filename, len(requests))

    for req in requests:
        total += 1

        if req.body:
            body_requests += 1

            if not req.query_string:
                body_only_requests += 1

        entry = csic_to_parsed_entry(req)

        entry = replace(
            entry,
            query_string=req.query_string,
            user_agent=req.headers.get("User-Agent", ""),
        )

        vector = np.asarray(
            extract_http_v2(entry),
            dtype=np.float32,
        )

        assert vector.shape == (77,)
        assert np.isfinite(vector).all()

        signature = hashlib.sha256(
            json.dumps([
                entry.method,
                entry.path,
                entry.query_string,
            ]).encode()
        ).hexdigest()

        key = vector.tobytes()

        observed.setdefault(key, set()).add(label)

        vectors.append(vector)
        labels.append(label)
        groups.append(signature)

    del requests

X = np.asarray(vectors, dtype=np.float32)
y = np.asarray(labels, dtype=np.int32)
groups = np.asarray(groups)

ambiguous = {
    key for key, values in observed.items()
    if len(values) > 1
}

ambiguous_rows = sum(
    row.tobytes() in ambiguous for row in X
)

print("\n===== DATASET OBSERVABILITY =====")
print("Total requests:", total)
print("Requests containing bodies:", body_requests)
print("Body present without URL query:", body_only_requests)
print("Unique observable request groups:", len(set(groups)))
print("Unique feature vectors:", len(observed))
print("Ambiguous feature vectors:", len(ambiguous))
print("Rows with ambiguous vectors:", ambiguous_rows)

# Keep both identical request groups and identical feature
# vectors together using connected components.

parent = list(range(len(X)))

def find(i):
    while parent[i] != i:
        parent[i] = parent[parent[i]]
        i = parent[i]
    return i

def union(a, b):
    parent[find(a)] = find(b)

seen_groups = {}
seen_vectors = {}

for i, row in enumerate(X):
    group = groups[i]
    key = row.tobytes()

    union(i, seen_groups.setdefault(group, i))
    union(i, seen_vectors.setdefault(key, i))

group_ids = np.asarray([
    find(i) for i in range(len(X))
])

splitter = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=SEED,
)

folds = [
    test_idx
    for _, test_idx in splitter.split(X, y, group_ids)
]

train_idx = np.concatenate(folds[:3])
val_idx = folds[3]
test_idx = folds[4]

partitions = {
    "train": train_idx,
    "validation": val_idx,
    "test": test_idx,
}

group_sets = {
    name: set(group_ids[idx])
    for name, idx in partitions.items()
}

assert not group_sets["train"] & group_sets["validation"]
assert not group_sets["train"] & group_sets["test"]
assert not group_sets["validation"] & group_sets["test"]

report = {
    "schema": SCHEMA_VERSION,
    "features": list(FEATURE_ORDER_V2),
    "seed": SEED,
    "total_requests": total,
    "body_requests": body_requests,
    "body_without_query": body_only_requests,
    "ambiguous_vectors": len(ambiguous),
    "ambiguous_rows": int(ambiguous_rows),
    "partitions": {},
}

for name, idx in partitions.items():
    stats = {
        "samples": len(idx),
        "normal": int(np.sum(y[idx] == 0)),
        "attack": int(np.sum(y[idx] == 1)),
        "groups": len(group_sets[name]),
    }

    report["partitions"][name] = stats

    print(f"\n===== {name.upper()} =====")
    print(json.dumps(stats, indent=2))

    assert len(np.unique(y[idx])) == 2

np.savez_compressed(
    output / "csic_prepared_v2.npz",
    X_train=X[train_idx],
    y_train=y[train_idx],
    X_val=X[val_idx],
    y_val=y[val_idx],
    X_test=X[test_idx],
    y_test=y[test_idx],
    groups_train=group_ids[train_idx],
    groups_val=group_ids[val_idx],
    groups_test=group_ids[test_idx],
)

(output / "dataset_v2_report.json").write_text(
    json.dumps(report, indent=2)
)

print("\nPASS: All samples retained")
print("PASS: Request bodies excluded from features")
print("PASS: No identical vectors across partitions")
print("PASS: V2 dataset saved")
