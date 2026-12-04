"""Prepare deduplicated CSIC development data."""

import hashlib
import json
import random
from pathlib import Path

import numpy as np
from sklearn.model_selection import train_test_split

from ml.data_loader import (
    parse_csic_file,
    csic_to_parsed_entry,
)
from app.core.features.extractor import extract_request_features
from app.core.features.encoder import encode_for_inference
from app.core.features.mappings import WINDOWED_FEATURE_NAMES

SEED = 42
random.seed(SEED)
np.random.seed(SEED)

base = Path("data/datasets/csic2010")
output = Path("data/evaluation")
output.mkdir(parents=True, exist_ok=True)

files = [
    ("normalTrafficTraining.txt", 0),
    ("normalTrafficTest.txt", 0),
    ("anomalousTrafficTest.txt", 1),
]

unique = {}
conflicts = set()

for filename, label in files:
    requests = parse_csic_file(base / filename, label)

    for req in requests:
        signature = hashlib.sha256(
            json.dumps([
                req.method,
                req.path,
                req.query_string,
                req.body,
            ]).encode()
        ).hexdigest()

        if signature in unique:
            if unique[signature].label != label:
                conflicts.add(signature)
        else:
            unique[signature] = req

    del requests

for signature in conflicts:
    unique.pop(signature, None)

print("Unique requests:", len(unique))
print("Conflicting request signatures:", len(conflicts))

vectors = {}

for req in unique.values():
    entry = csic_to_parsed_entry(req)
    features = extract_request_features(entry)

    for name in WINDOWED_FEATURE_NAMES:
        features[name] = 0.0

    vector = np.asarray(
        encode_for_inference(features),
        dtype=np.float32,
    )

    assert vector.shape == (35,)
    assert np.isfinite(vector).all()

    key = vector.tobytes()

    if key not in vectors:
        vectors[key] = (vector, {req.label})
    else:
        vectors[key][1].add(req.label)

clean = [
    (vector, next(iter(labels)))
    for vector, labels in vectors.values()
    if len(labels) == 1
]

print("Unique feature vectors:", len(vectors))
print("Ambiguous feature vectors:", len(vectors) - len(clean))

X = np.asarray([v for v, _ in clean], dtype=np.float32)
y = np.asarray([label for _, label in clean], dtype=np.int32)

X_train, X_temp, y_train, y_temp = train_test_split(
    X, y,
    test_size=0.30,
    random_state=SEED,
    stratify=y,
)

X_val, X_test, y_val, y_test = train_test_split(
    X_temp, y_temp,
    test_size=0.50,
    random_state=SEED,
    stratify=y_temp,
)

partitions = {
    "train": (X_train, y_train),
    "validation": (X_val, y_val),
    "test": (X_test, y_test),
}

keys = {
    name: {row.tobytes() for row in features}
    for name, (features, labels) in partitions.items()
}

assert not keys["train"] & keys["validation"]
assert not keys["train"] & keys["test"]
assert not keys["validation"] & keys["test"]

for name, (features, labels) in partitions.items():
    print(f"\n===== {name.upper()} =====")
    print("Samples:", len(features))
    print("Normal:", int(np.sum(labels == 0)))
    print("Attack:", int(np.sum(labels == 1)))
    print("Features:", features.shape[1])

np.savez_compressed(
    output / "csic_prepared.npz",
    X_train=X_train,
    y_train=y_train,
    X_val=X_val,
    y_val=y_val,
    X_test=X_test,
    y_test=y_test,
)

print("\nPASS: No identical feature vectors across partitions")
print("PASS: Dataset partitions saved")
