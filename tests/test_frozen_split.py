import hashlib
import json
import tempfile
from pathlib import Path

import pandas as pd
import pytest

from scripts.verify_frozen_split import verify_frozen_manifest


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="linksentry-frozen-test-", dir=Path.cwd()) as directory:
        yield Path(directory)


def _write_fixture(tmp_path, rows):
    manifest = tmp_path / "manifest.csv"
    metadata = tmp_path / "metadata.json"
    pd.DataFrame(rows).to_csv(manifest, index=False)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    metadata.write_text(json.dumps({"status": "FROZEN", "frozen_manifest_sha256": digest}), encoding="utf-8")
    return manifest, metadata


def test_frozen_verifier_accepts_valid_disjoint_manifest(tmp_path):
    manifest, metadata = _write_fixture(tmp_path, [
        {"sample_id": "a", "group_key_sha256": "g1", "assigned_split": "train"},
        {"sample_id": "b", "group_key_sha256": "g2", "assigned_split": "validation"},
        {"sample_id": "c", "group_key_sha256": "g3", "assigned_split": "test"},
    ])
    result = verify_frozen_manifest(manifest, metadata)
    assert result["ok"] is True
    assert result["pairwise_group_intersections"] == {
        "train_validation": 0,
        "train_test": 0,
        "validation_test": 0,
    }


def test_frozen_verifier_fails_checksum_mismatch(tmp_path):
    manifest, metadata = _write_fixture(tmp_path, [
        {"sample_id": "a", "group_key_sha256": "g1", "assigned_split": "train"},
    ])
    meta = json.loads(metadata.read_text(encoding="utf-8"))
    meta["frozen_manifest_sha256"] = "0" * 64
    metadata.write_text(json.dumps(meta), encoding="utf-8")
    result = verify_frozen_manifest(manifest, metadata)
    assert result["ok"] is False
    assert any("SHA-256" in failure for failure in result["failures"])


def test_frozen_verifier_fails_group_overlap_even_with_matching_hash(tmp_path):
    manifest, metadata = _write_fixture(tmp_path, [
        {"sample_id": "a", "group_key_sha256": "g1", "assigned_split": "train"},
        {"sample_id": "b", "group_key_sha256": "g1", "assigned_split": "test"},
    ])
    result = verify_frozen_manifest(manifest, metadata)
    assert result["ok"] is False
    assert result["pairwise_group_intersections"]["train_test"] == 1


def test_frozen_verifier_fails_quarantined_rows(tmp_path):
    manifest, metadata = _write_fixture(tmp_path, [
        {"sample_id": "a", "group_key_sha256": "g1", "assigned_split": "quarantined_unparseable_group"},
    ])
    result = verify_frozen_manifest(manifest, metadata)
    assert result["ok"] is False
    assert result["quarantined_rows"] == 1
