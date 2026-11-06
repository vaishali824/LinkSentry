import json
from pathlib import Path

from scripts.baseline_model_comparison import feature_columns


def test_feature_families_cover_each_extractor_feature_exactly_once():
    root = Path(__file__).resolve().parents[1]
    config = json.loads((root / "configs/feature_families.json").read_text(encoding="utf-8"))
    metadata = json.loads((root / "data/processed/features_123e1a35.metadata.json").read_text(encoding="utf-8"))
    extractor_features = set(feature_columns(metadata["column_names_and_order"]))
    assigned = [feature for members in config["families"].values() for feature in members]
    assert set(assigned) == extractor_features
    assert len(assigned) == len(set(assigned))
