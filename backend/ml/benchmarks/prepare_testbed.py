"""Prepare access-log-compatible testbed features."""

import ast
import json
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.model_selection import StratifiedGroupKFold

from app.core.ingestion.parsers import ParsedLogEntry
from app.core.features.extractor import extract_request_features
from app.core.features.encoder import encode_for_inference
from app.core.features.mappings import (
    FEATURE_ORDER,
    WINDOWED_FEATURE_NAMES,
)

base = Path("data/evaluation")
path = next(
    Path("data/datasets/testbed/extracted").rglob(
        "testbed.parquet"
    )
)

df = pd.read_parquet(path)

def clean(value, default=""):
    return default if pd.isna(value) else str(value)

def headers(value):
    value = clean(value)
    if not value:
        return {}
    for parser in (json.loads, ast.literal_eval):
        try:
            result = parser(value)
            if isinstance(result, dict):
                return {
                    str(k).lower(): str(v)
                    for k, v in result.items()
                }
        except (ValueError, SyntaxError, TypeError):
            continue
    return {}

vectors = []
labels = []
groups = []
missing_headers = 0
skipped = 0

for row in df.itertuples(index=False):
    if row.label not in ("benign", "attack"):
        skipped += 1
        continue

    if pd.isna(row.response_status):
        skipped += 1
        continue

    h = headers(row.headers)

    if not h:
        missing_headers += 1

    timestamp = pd.to_datetime(
        row.timestamp, utc=True, errors="coerce"
    )

    if pd.isna(timestamp):
        skipped += 1
        continue

    entry = ParsedLogEntry(
        ip=clean(row.src_ip),
        timestamp=timestamp.to_pydatetime(),
        method=clean(row.http_method),
        path=clean(row.url_path_raw)
             or clean(row.url_path),
        query_string=clean(row.url_query).lstrip("?"),
        status_code=int(row.response_status),
        response_size=(
            0 if pd.isna(row.response_size)
            else int(row.response_size)
        ),
        referer=h.get("referer", ""),
        user_agent=h.get("user-agent", ""),
        raw_line="",
    )

    features = extract_request_features(entry)

    features.update({
        name: 0.0
        for name in WINDOWED_FEATURE_NAMES
    })

    vector = np.asarray(
        encode_for_inference(features),
        dtype=np.float32
    ).reshape(-1)

    assert len(vector) == len(FEATURE_ORDER)

    campaign = clean(row.campaign_id)
    session = clean(row.session_id)
    capture = clean(row.capture_id)

    group = clean(row.app) + ":" + (
        campaign or session or capture
    )

    vectors.append(vector)
    labels.append(int(row.label == "attack"))
    groups.append(group)

X = np.asarray(vectors, dtype=np.float32)
y = np.asarray(labels, dtype=np.int64)
groups = np.asarray(groups)

assert np.isfinite(X).all()
assert len(np.unique(groups)) >= 5

splitter = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42,
)

folds = [
    test for _, test in splitter.split(X, y, groups)
]

partitions = {
    "train": np.concatenate(folds[:3]),
    "val": folds[3],
    "test": folds[4],
}

# Remove identical feature vectors from training
# when they occur in either reserved partition.
reserved = {
    X[i].tobytes()
    for i in np.concatenate(folds[3:])
}

original_train = len(partitions["train"])

partitions["train"] = np.asarray([
    i for i in partitions["train"]
    if X[i].tobytes() not in reserved
], dtype=np.int64)

# Keep validation and test vectors disjoint.
test_vectors = {
    X[i].tobytes() for i in partitions["test"]
}

partitions["val"] = np.asarray([
    i for i in partitions["val"]
    if X[i].tobytes() not in test_vectors
], dtype=np.int64)

arrays = {}
report = {
    "source": "Web Attack Detector testbed",
    "input_rows": len(df),
    "skipped_rows": skipped,
    "unparsed_headers": missing_headers,
    "training_overlap_removed": (
        original_train - len(partitions["train"])
    ),
    "features": len(FEATURE_ORDER),
    "partitions": {},
}

for name, idx in partitions.items():
    counts = np.bincount(y[idx], minlength=2)

    assert min(counts) >= 100, (
        f"Insufficient class coverage in {name}: {counts}"
    )

    arrays[f"X_{name}"] = X[idx]
    arrays[f"y_{name}"] = y[idx]

    report["partitions"][name] = {
        "samples": len(idx),
        "benign": int(counts[0]),
        "attack": int(counts[1]),
        "groups": len(np.unique(groups[idx])),
    }

for a, b in [
    ("train", "val"),
    ("train", "test"),
    ("val", "test"),
]:
    ia, ib = partitions[a], partitions[b]

    assert not set(groups[ia]) & set(groups[ib])
    assert not (
        {X[i].tobytes() for i in ia}
        & {X[i].tobytes() for i in ib}
    )

base.mkdir(exist_ok=True, parents=True)

np.savez_compressed(
    base / "testbed_prepared.npz",
    **arrays,
)

(base / "testbed_preparation.json").write_text(
    json.dumps(report, indent=2)
)

print(json.dumps(report, indent=2))
print("PASS: Testbed preparation complete")
