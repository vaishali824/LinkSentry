from __future__ import annotations

from linksentry.features.url_features import extract_features

from app.services.indicators import build_indicators
from app.services.predictor import predict
from app.services.url_policy import parse_url


def classify_score(score: float, phishing_threshold: float) -> tuple[str, str]:
    if score >= phishing_threshold:
        return "Phishing", "red"
    if score >= 0.5:
        return "Likely suspicious", "orange"
    return "No strong phishing signal", "green"


def assess_url(raw_url: str, model_path: str, threshold: float, max_url_length: int) -> dict:
    parsed = parse_url(raw_url, max_url_length)
    features = extract_features(parsed.raw)
    if features["parse_failed"]:
        raise ValueError("The URL could not be analyzed safely.")

    score, _category = predict(features, model_path, threshold, "hist_gradient_boosting")
    category, severity = classify_score(score, threshold)
    return {
        "raw_url": parsed.raw,
        "category": category,
        "severity": severity,
        "score": round(score, 6),
        "threshold": threshold,
        "model_name": "hist_gradient_boosting",
        "indicators": build_indicators(features),
        "model_unavailable": False,
        "message": (
            "This estimate uses URL text only. It is not calibrated in this MVP "
            "and does not prove that a URL is safe or malicious."
        ),
    }
