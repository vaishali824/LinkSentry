import hashlib
import json
import tempfile
from pathlib import Path

import pandas as pd
import pytest

from scripts.baseline_model_comparison import (assert_no_test_ids, feature_columns,
                                               load_train_validation, select_recall_threshold)


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="linksentry-baseline-loader-", dir=Path.cwd()) as directory:
        yield Path(directory)


def test_loader_never_returns_test_sample_ids(tmp_path):
    table = tmp_path / "features.csv"
    manifest = tmp_path / "manifest.csv"
    metadata = tmp_path / "metadata.json"
    frame = pd.DataFrame({
        "sample_id": ["train-id", "validation-id", "test-id"],
        "original_label": [0, 1, 0], "internal_phishing_label": [1, 0, 1],
        "assigned_split": ["train", "validation", "test"], "url_length": [25, 30, 50],
    })
    frame.to_csv(table, index=False, lineterminator="\n")
    pd.DataFrame({"sample_id": ["train-id", "validation-id", "test-id"],
                  "group_key_sha256": ["g1", "g2", "g3"],
                  "assigned_split": ["train", "validation", "test"]}).to_csv(manifest, index=False)
    metadata.write_text(json.dumps({"feature_table_sha256": hashlib.sha256(table.read_bytes()).hexdigest()}), encoding="utf-8")
    data = load_train_validation(table, metadata, manifest)
    seen = set(data.train_ids.astype(str)) | set(data.validation_ids.astype(str))
    assert seen == {"train-id", "validation-id"}
    assert "test-id" not in seen


def test_test_ids_crossing_boundary_raises():
    with pytest.raises(AssertionError, match="Test sample IDs crossed"):
        assert_no_test_ids(["training-id", "test-id"], ["test-id"])


def test_feature_matrix_excludes_all_identifiers_split_and_labels():
    columns = ["sample_id", "url_hash", "group_key_sha256", "split", "assigned_split",
               "original_label", "internal_phishing_label", "url_sha256", "url_length", "host_is_ip"]
    assert feature_columns(columns) == ["url_length", "host_is_ip"]


def test_recall_threshold_is_chosen_from_positive_train_oof_scores():
    import numpy as np
    y = np.array([1, 1, 1, 1, 0, 0])
    scores = np.array([0.1, 0.2, 0.8, 0.9, 0.7, 0.6])
    threshold = select_recall_threshold(y, scores, target=0.75)
    assert threshold == 0.2
