from __future__ import annotations

import json
from pathlib import Path

from linksentry.features.url_features import extract_features

from app.services.indicators import build_indicators
from app.services.predictor import predict
from app.services.url_policy import parse_url


CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "known_reputable_domains.json"
_REPUTABLE_CONFIG = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
REPUTABLE_DOMAINS = frozenset(str(domain).lower().lstrip(".") for domain in _REPUTABLE_CONFIG["domains"])


def is_reputable_domain(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in REPUTABLE_DOMAINS)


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
    policy_override = is_reputable_domain(parsed.ascii_host)
    if policy_override:
        category = "No strong phishing signal"
        severity = "green"
    indicators = build_indicators(features)
    if policy_override:
        indicators.insert(0, {
            "text": "The host is under the manually maintained reputable-domain policy.",
            "feature": "known_reputable_domain",
            "value": True,
        })
    return {
        "raw_url": parsed.raw,
        "category": category,
        "severity": severity,
        "score": round(score, 6),
        "threshold": threshold,
        "model_name": "hist_gradient_boosting",
        "indicators": indicators,
        "policy_override": policy_override,
        "model_unavailable": False,
        "message": (
            "The local reputable-domain policy overrides the raw model category for "
            "this MVP. This uses URL text only, is not calibrated, and does not prove "
            "that a URL is safe or malicious."
        ),
    }
