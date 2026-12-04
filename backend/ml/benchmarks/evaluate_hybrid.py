"""Compare detection engines on corrected CSIC traffic."""

import hashlib
import json
import random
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
)

from ml.data_loader import (
    parse_csic_file,
    csic_to_parsed_entry,
)
from app.core.features.extractor import extract_request_features
from app.core.features.encoder import encode_for_inference
from app.core.features.mappings import WINDOWED_FEATURE_NAMES
from app.core.detection.rules import RuleEngine
from app.core.detection.inference import InferenceEngine
from app.core.detection.behavioral import protect_behavioral_score
from app.core.detection.ensemble import (
    normalize_ae_score,
    normalize_if_score,
    fuse_scores,
    blend_scores,
)

random.seed(42)
np.random.seed(42)

base = Path("data/datasets/csic2010")
output = Path("data/evaluation")

live = Path("data/models")
candidate = output / "candidate_models"

def hashes(directory):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in directory.iterdir()
        if p.is_file()
    }

before = hashes(live)
candidate_before = hashes(candidate)

requests = (
    parse_csic_file(base / "normalTrafficTest.txt", 0)
    + parse_csic_file(base / "anomalousTrafficTest.txt", 1)
)

rule_engine = RuleEngine()

vectors = []
labels = []
rule_scores = []
components = []

print("Preparing corrected HTTP features...", flush=True)

start = time.perf_counter()

for req in requests:
    entry = csic_to_parsed_entry(req)
    features = extract_request_features(entry)

    for name in WINDOWED_FEATURE_NAMES:
        features[name] = 0.0

    result = rule_engine.score_request(features, entry)

    vectors.append(encode_for_inference(features))
    labels.append(req.label)
    rule_scores.append(result.threat_score)
    components.append(result.component_scores)

X = np.asarray(vectors, dtype=np.float32)
y = np.asarray(labels, dtype=np.int32)
rule_scores = np.asarray(rule_scores)

assert X.shape == (61065, 35)
assert np.isfinite(X).all()

preprocessing_seconds = time.perf_counter() - start

del requests
del vectors

report = {}

def evaluate(name, scores):
    scores = np.asarray(scores)

    assert np.isfinite(scores).all()

    pred = (scores >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, pred, labels=[0, 1]
    ).ravel()

    metrics = {
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(
            precision_score(y, pred, zero_division=0)
        ),
        "recall": float(
            recall_score(y, pred, zero_division=0)
        ),
        "f1": float(
            f1_score(y, pred, zero_division=0)
        ),
        "roc_auc": float(roc_auc_score(y, scores)),
        "average_precision": float(
            average_precision_score(y, scores)
        ),
        "false_positive_rate": float(fp / (fp + tn)),
        "false_negative_rate": float(fn / (fn + tp)),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
    }

    report[name] = metrics

    print(f"\n===== {name.upper()} =====")
    print(json.dumps(metrics, indent=2))

protected_rules = [
    protect_behavioral_score(r, c)
    for r, c in zip(rule_scores, components)
]

evaluate("rule_based", protected_rules)

for name, directory in [
    ("original", live),
    ("candidate", candidate),
]:
    print(f"\nLoading {name} models...", flush=True)

    engine = InferenceEngine(str(directory))
    assert engine.is_loaded

    ml_scores = []

    engine.predict(X[:32])

    start = time.perf_counter()

    for offset in range(0, len(X), 512):
        raw = engine.predict(X[offset:offset + 512])
        assert raw is not None

        for a, r, i in zip(
            raw["ae"], raw["rf"], raw["if"]
        ):
            ml_scores.append(
                fuse_scores(
                    {
                        "ae": normalize_ae_score(
                            a, engine.threshold
                        ),
                        "rf": r,
                        "if": normalize_if_score(i),
                    },
                    {"ae": 0.4, "rf": 0.4, "if": 0.2},
                )
            )

    elapsed = time.perf_counter() - start

    hybrid = [
        protect_behavioral_score(
            blend_scores(m, r),
            c,
        )
        for m, r, c in zip(
            ml_scores, rule_scores, components
        )
    ]

    evaluate(f"{name}_ensemble", ml_scores)
    evaluate(f"{name}_hybrid", hybrid)

    report[f"{name}_performance"] = {
        "inference_and_fusion_seconds": elapsed,
        "samples_per_second": len(X) / elapsed,
        "amortized_ms_per_sample": (
            elapsed * 1000 / len(X)
        ),
    }

    del engine
    del ml_scores
    del hybrid

report["dataset"] = {
    "samples": len(X),
    "normal": int(np.sum(y == 0)),
    "attack": int(np.sum(y == 1)),
    "preprocessing_and_rules_seconds": preprocessing_seconds,
    "candidate_training_overlap_possible": True,
    "independent_holdout": False,
}

assert before == hashes(live)
assert candidate_before == hashes(candidate)

(output / "hybrid_comparison.json").write_text(
    json.dumps(report, indent=2)
)

print("\nPASS: Corrected traffic comparison completed")
print("PASS: All model artifacts unchanged")
