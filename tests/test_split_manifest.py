import hashlib
import json
import tempfile
from pathlib import Path

import pandas as pd
import pytest

from scripts.create_split_manifest import create_manifest, group_for_url, level2_key, level3_key


@pytest.fixture
def tmp_path():
    # The managed Windows temp location is not writable in this workspace.
    with tempfile.TemporaryDirectory(prefix="linksentry-split-test-", dir=Path.cwd()) as directory:
        yield Path(directory)


def _make_csv(path: Path) -> Path:
    frame = pd.DataFrame({
        "URL": [
            "https://www.example.com/good",
            "https://www.example.com/phish",
            "https://www.example.com/good",  # same-label exact duplicate; keep first
            "https://conflict.example.net/x",
            "https://conflict.example.net/x",  # conflicting duplicate; quarantine both
            "https://other.com/a",
            "https://other.org/b",
            "https://[broken",
        ],
        "label": [1, 0, 1, 0, 1, 1, 0, 1],
    })
    frame.to_csv(path, index=False)
    return path


def test_manifest_is_reproducible_and_contains_no_plaintext(tmp_path):
    source = _make_csv(tmp_path / "source.csv")
    out1, meta1 = tmp_path / "m1.csv", tmp_path / "m1.json"
    out2, meta2 = tmp_path / "m2.csv", tmp_path / "m2.json"
    first = create_manifest(source, out1, meta1, seed=73)
    second = create_manifest(source, out2, meta2, seed=73)
    assert out1.read_bytes() == out2.read_bytes()
    assert first["metadata"]["candidate_manifest_sha256"] == second["metadata"]["candidate_manifest_sha256"]
    manifest_text = out1.read_text(encoding="utf-8")
    assert "example.com" not in manifest_text
    assert "https://" not in manifest_text
    assert hashlib.sha256(out1.read_bytes()).hexdigest() == first["metadata"]["candidate_manifest_sha256"]
    assert json.loads(meta1.read_text(encoding="utf-8"))["status"] == "DRAFT — NOT APPROVED FOR TRAINING"


def test_duplicate_policy_and_label_mapping(tmp_path):
    source = _make_csv(tmp_path / "source.csv")
    manifest = tmp_path / "manifest.csv"
    result = create_manifest(source, manifest, tmp_path / "metadata.json", seed=73)
    meta = result["metadata"]
    assert meta["exact_duplicate_summary"]["same_label_duplicate_rows_removed"] == 1
    assert meta["exact_duplicate_summary"]["conflicting_duplicate_groups"] == 1
    assert meta["exact_duplicate_summary"]["conflicting_duplicate_rows_quarantined"] == 2
    rows = pd.read_csv(manifest)
    assert not rows["url_sha256"].duplicated().any()
    assert set(rows["internal_phishing_label"]) == {0, 1}
    assert ((rows["original_label"] == 0) == (rows["internal_phishing_label"] == 1)).all()


def test_mixed_domain_stays_in_one_split_and_unparseable_is_quarantined(tmp_path):
    source = _make_csv(tmp_path / "source.csv")
    manifest = tmp_path / "manifest.csv"
    result = create_manifest(source, manifest, tmp_path / "metadata.json", seed=73)
    rows = pd.read_csv(manifest)
    example_hash = hashlib.sha256(b"reg:example.com").hexdigest()
    example_rows = rows[rows["registrable_domain_group_sha256"] == example_hash]
    assert len(example_rows) == 2
    assert example_rows["assigned_split"].nunique() == 1
    assert result["metadata"]["quarantined_unparseable_sample_count"] == 1
    assert result["metadata"]["pairwise_group_intersections"] == {
        "train_validation": 0,
        "train_test": 0,
        "validation_test": 0,
    }


def test_manifest_refuses_missing_groups_by_quarantining_them(tmp_path):
    source = tmp_path / "bad.csv"
    pd.DataFrame({"URL": ["https://[bad"], "label": [1]}).to_csv(source, index=False)
    result = create_manifest(source, tmp_path / "manifest.csv", tmp_path / "metadata.json", seed=1)
    assert result["metadata"]["quarantined_unparseable_sample_count"] == 1
    assert len(pd.read_csv(tmp_path / "manifest.csv")) == 0


def test_ip_urls_use_canonical_ip_group():
    first, first_type, first_error = group_for_url("http://192.0.2.1/login")
    second, second_type, second_error = group_for_url("https://192.0.2.1:443/other")
    assert first == second == "ip:192.0.2.1"
    assert first_type == second_type == "ip-literal"
    assert first_error is second_error is None


def test_normalization_levels_keep_conservative_and_diagnostic_rules_separate():
    a = "HTTPS://EXAMPLE.com:443/a?x=1#one"
    b = "https://example.com/a?x=1#two"
    assert level2_key(a) != level2_key(b)  # fragment is preserved at level 2
    assert level3_key(a) == level3_key(b)  # fragment dropping is diagnostic only
    assert level2_key("https://example.com:443/a") == level2_key("HTTPS://EXAMPLE.COM/a")
    assert level2_key("https://example.com./a") != level2_key("https://example.com/a")
    assert level2_key("https://example.com/a/") != level2_key("https://example.com/a")
    assert level2_key("https://example.com:/a") != level2_key("https://example.com/a")
    assert level2_key("https://example.com/a?") != level2_key("https://example.com/a")
    assert level2_key("https://example.com/a#") != level2_key("https://example.com/a")
