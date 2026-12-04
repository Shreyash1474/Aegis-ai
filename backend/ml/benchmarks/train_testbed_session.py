"""Train isolated AEGIS-AI benchmark candidate models."""

import hashlib
import json
import logging
import random
import time
from pathlib import Path

import numpy as np
import torch

from ml.train_autoencoder import train_autoencoder
from ml.train_classifiers import (
    train_random_forest,
    train_isolation_forest,
)
from ml.export_onnx import (
    export_autoencoder,
    export_random_forest,
    export_isolation_forest,
)
from app.core.features.mappings import FEATURE_ORDER
from app.core.detection.inference import InferenceEngine

logging.basicConfig(level=logging.INFO)

random.seed(42)
np.random.seed(42)
torch.manual_seed(42)
torch.set_num_threads(2)

base = Path("data/evaluation")
output = base / "testbed_session_models"
live = Path("data/models")

assert output.resolve() != live.resolve()

output.mkdir(parents=True, exist_ok=False)

def hashes(directory):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in directory.iterdir()
        if p.is_file()
    }

before = hashes(live)

with np.load(base / "testbed_session_prepared.npz") as dataset:
    X_train = dataset["X_train"]
    y_train = dataset["y_train"]

X_normal = X_train[y_train == 0].copy()
np.random.default_rng(42).shuffle(X_normal)

assert X_train.shape[1] == 35
assert len(X_normal) >= 100

print("Training samples:", len(X_train), flush=True)
print("Normal samples:", len(X_normal), flush=True)

timings = {}

print("\n===== TRAINING AUTOENCODER =====", flush=True)

start = time.perf_counter()

ae = train_autoencoder(
    X_normal,
    epochs=100,
    batch_size=256,
    patience=10,
)

export_autoencoder(
    ae["model"],
    output / "ae.onnx",
)

ae["scaler"].save_json(
    output / "scaler.json",
    feature_names=list(FEATURE_ORDER),
)

(output / "threshold.json").write_text(
    json.dumps({
        "threshold": float(ae["threshold"])
    }, indent=2)
)

timings["autoencoder_seconds"] = time.perf_counter() - start

print("Autoencoder completed", flush=True)
print("Threshold:", ae["threshold"])
print("Final training loss:", ae["history"]["train_loss"][-1])
print("Final validation loss:", ae["history"]["val_loss"][-1])

print("\n===== TRAINING RANDOM FOREST =====", flush=True)

start = time.perf_counter()

rf = train_random_forest(
    X_train,
    y_train,
    n_estimators=200,
    max_depth=20,
)

export_random_forest(
    rf["model"],
    35,
    output / "rf.onnx",
)

timings["random_forest_seconds"] = time.perf_counter() - start

print("Random Forest completed", flush=True)
print("Internal metrics:", rf["metrics"])

print("\n===== TRAINING ISOLATION FOREST =====", flush=True)

start = time.perf_counter()

iso = train_isolation_forest(
    X_normal,
    n_estimators=200,
)

export_isolation_forest(
    iso["model"],
    35,
    output / "if.onnx",
)

timings["isolation_forest_seconds"] = time.perf_counter() - start

print("Isolation Forest completed", flush=True)

print("\n===== VERIFYING CANDIDATE MODELS =====")

engine = InferenceEngine(str(output))

assert engine.is_loaded, "Candidate ONNX loading failed"

prediction = engine.predict(X_train[:32])

assert prediction is not None

for name in ("ae", "rf", "if"):
    assert len(prediction[name]) == 32
    assert np.isfinite(prediction[name]).all()

assert before == hashes(live), "Live model artifacts changed"

report = {
    "seed": 42,
    "training_samples": len(X_train),
    "normal_training_samples": len(X_normal),
    "features": 35,
    "timings": timings,
    "total_training_export_seconds": sum(timings.values()),
    "candidate_hashes": hashes(output),
    "live_models_unchanged": True,
}

(base / "testbed_session_training.json").write_text(
    json.dumps(report, indent=2)
)

print(json.dumps(report, indent=2))

print("\nPASS: All candidate models trained and exported")
print("PASS: ONNX inference verified")
print("PASS: Existing live models unchanged")
print("PASS: Reserved validation and test sets not used")
