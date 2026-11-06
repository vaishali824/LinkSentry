import json
import tempfile
from pathlib import Path

import pandas as pd
import pytest

from scripts.verify_feature_table import verify_feature_table


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="linksentry-feature-verify-", dir=Path.cwd()) as directory:
        yield Path(directory)


def _fixture(tmp_path, columns=None, ids=None):
    columns = columns or ["sample_id", "internal_phishing_label", "url_length"]
    ids = ids or ["a", "b"]
    data = {column: (ids if column == "sample_id" else [0, 1]) for column in columns}
    table = tmp_path / "features.csv"
    manifest = tmp_path / "manifest.csv"
    metadata = tmp_path / "metadata.json"
    pd.DataFrame(data).to_csv(table, index=False, lineterminator="\n")
    pd.DataFrame({"sample_id": ["a", "b"]}).to_csv(manifest, index=False)
    import hashlib
    metadata.write_text(json.dumps({
        "feature_table_sha256": hashlib.sha256(table.read_bytes()).hexdigest(),
        "row_count": len(ids),
        "column_names_and_order": columns,
    }), encoding="utf-8")
    return table, metadata, manifest


def test_valid_feature_table(tmp_path):
    assert verify_feature_table(*_fixture(tmp_path))["ok"]


def test_hash_mismatch_fails(tmp_path):
    table, metadata, manifest = _fixture(tmp_path)
    metadata.write_text(metadata.read_text().replace('"feature_table_sha256": "', '"feature_table_sha256": "0'), encoding="utf-8")
    assert "feature table SHA-256 differs from metadata" in verify_feature_table(table, metadata, manifest)["failures"]


def test_changed_column_fails(tmp_path):
    table, metadata, manifest = _fixture(tmp_path)
    data = pd.read_csv(table).rename(columns={"url_length": "other"})
    data.to_csv(table, index=False, lineterminator="\n")
    result = verify_feature_table(table, metadata, manifest)
    assert "feature table SHA-256 differs from metadata" in result["failures"]
    assert "column names/order differ from metadata" in result["failures"]


def test_sample_id_mismatch_fails(tmp_path):
    table, metadata, manifest = _fixture(tmp_path, ids=["a", "c"])
    result = verify_feature_table(table, metadata, manifest)
    assert "feature table sample IDs differ from frozen manifest" in result["failures"]


def test_forbidden_url_column_fails(tmp_path):
    table, metadata, manifest = _fixture(tmp_path, columns=["sample_id", "URL"])
    assert "forbidden URL column is present" in verify_feature_table(table, metadata, manifest)["failures"]
