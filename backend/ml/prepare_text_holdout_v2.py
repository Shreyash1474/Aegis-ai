"""Prepare observable HTTP text for lexical classification."""

from dataclasses import replace
from pathlib import Path

import numpy as np

from ml.data_loader import (
    parse_csic_file,
    csic_to_parsed_entry,
)

from app.core.features.http_v2 import (
    extract_http_v2,
    decode_content,
)

base = Path("data/evaluation")
dataset = Path("data/datasets/csic2010")

with np.load(base / "csic_prepared_v2.npz") as data:
    lookup = {}
    expected = {}

    for partition in ["train", "val", "test"]:
        X = data[f"X_{partition}"]
        y = data[f"y_{partition}"]

        expected[partition] = len(y)

        for row in X:
            key = row.tobytes()

            if key in lookup:
                assert lookup[key] == partition

            lookup[key] = partition

texts = {
    "test": [],
}

labels = {
    "test": [],
}

files = [
    ("normalTrafficTraining.txt", 0),
    ("normalTrafficTest.txt", 0),
    ("anomalousTrafficTest.txt", 1),
]

for filename, label in files:

    print("Processing:", filename, flush=True)

    for req in parse_csic_file(
        dataset / filename, label
    ):
        entry = replace(
            csic_to_parsed_entry(req),
            query_string=req.query_string,
            user_agent=req.headers.get("User-Agent", ""),
        )

        vector = np.asarray(
            extract_http_v2(entry),
            dtype=np.float32,
        )

        partition = lookup[vector.tobytes()]

        if partition != "test":
            continue

        uri = entry.path

        if entry.query_string:
            uri += "?" + entry.query_string

        text = (
            entry.method.upper()
            + " " + uri
            + " DECODED "
            + decode_content(uri)
        )

        texts[partition].append(text)
        labels[partition].append(label)

for partition in ["test"]:
    assert len(texts[partition]) == expected[partition]

    print(
        partition,
        "samples:", len(texts[partition]),
        "unique texts:", len(set(texts[partition])),
    )


with np.load(base / "csic_text_v2.npz") as development:
    assert not set(texts["test"]) & set(development["text_train"])
    assert not set(texts["test"]) & set(development["text_val"])



np.savez_compressed(
    base / "csic_text_v2_test.npz",
    text_test=np.asarray(texts["test"]),
    y_test=np.asarray(labels["test"]),
)

print("PASS: Reserved test partition prepared")
print("PASS: No identical text across partitions")
