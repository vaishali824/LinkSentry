"""Deterministic feature extractors that do not access the network."""

from .url_features import extract_features
from .perturbations import apply_perturbation

__all__ = ["extract_features", "apply_perturbation"]
