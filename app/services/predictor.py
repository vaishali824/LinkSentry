from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
METADATA_PATH = ROOT / "models" / "candidate_models_metadata.json"


class PredictionUnavailable(RuntimeError):
    def as_result(self, raw_url: str) -> dict:
        return {
            "raw_url": raw_url,
            "category": "Unavailable",
            "severity": "gray",
            "policy_override": False,
            "score": None,
            "threshold": None,
            "model_name": "unknown",
            "indicators": [],
            "model_unavailable": True,
            "message": "The local model is unavailable. Deterministic indicators are not a model assessment.",
        }


def load_features() -> list[str]:
    metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    features = metadata.get("features")
    if not isinstance(features, list) or not all(isinstance(name, str) for name in features):
        raise PredictionUnavailable("Invalid model feature metadata.")
    return features


def predict(features: dict, model_path: str, threshold: float, model_name: str) -> tuple[float, str]:
    feature_names = load_features()
    missing = [name for name in feature_names if name not in features]
    extra = [name for name in features if name not in feature_names]
    if missing or extra:
        raise PredictionUnavailable("URL feature schema does not match the model metadata.")

    try:
        model = joblib.load(model_path)
        frame = pd.DataFrame([{name: float(features[name]) for name in feature_names}])
        if hasattr(model, "predict_proba"):
            score = float(model.predict_proba(frame)[0, 1])
        else:
            raise PredictionUnavailable("The model artifact does not provide a probability score.")
    except PredictionUnavailable:
        raise
    except Exception as exc:
        raise PredictionUnavailable("The local model artifact could not be loaded.") from exc

    category = "Likely phishing" if score >= threshold else "No strong phishing signal"
    return score, category
