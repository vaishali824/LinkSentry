import hashlib
from collections import Counter
import tempfile
from pathlib import Path

import pandas as pd
import pytest

from scripts.create_split_manifest_v2 import assign_groups_v2, create_manifest_v2


@pytest.fixture
def tmp_path():
    # The managed Windows pytest temp root is not writable in this workspace.
    with tempfile.TemporaryDirectory(prefix="linksentry-split-v2-test-", dir=Path.cwd()) as directory:
        yield Path(directory)


def _many_domains_csv(path):
    rows = []
    for domain_i in range(480):
        # Two URL paths per domain ensures v2 must distribute multi-URL groups.
        first_label = domain_i % 2
        second_label = 1 - first_label if domain_i % 8 == 0 else first_label
        rows.extend([
            {"URL": f"https://domain{domain_i}.com/a", "label": first_label},
            {"URL": f"https://domain{domain_i}.com/b", "label": second_label},
        ])
    pd.DataFrame(rows).to_csv(path, index=False)
    return path


def test_v2_determinism_and_group_key_column_rename(tmp_path):
    source = _many_domains_csv(tmp_path / "source.csv")
    first = create_manifest_v2(source, tmp_path / "v2a.csv", tmp_path / "v2a.json", seed=41)
    second = create_manifest_v2(source, tmp_path / "v2b.csv", tmp_path / "v2b.json", seed=41)
    assert (tmp_path / "v2a.csv").read_bytes() == (tmp_path / "v2b.csv").read_bytes()
    rows = pd.read_csv(tmp_path / "v2a.csv")
    assert "group_key_sha256" in rows.columns
    assert "registrable_domain_group_sha256" not in rows.columns
    assert first["metadata"]["candidate_manifest_sha256"] == second["metadata"]["candidate_manifest_sha256"]
    assert hashlib.sha256((tmp_path / "v2a.csv").read_bytes()).hexdigest() == first["metadata"]["candidate_manifest_sha256"]
    assert first["metadata"]["status"] == "DRAFT — NOT APPROVED FOR TRAINING"


def test_v2_has_zero_overlap_and_mixed_groups_intact_with_multigroup_holdouts(tmp_path):
    source = _many_domains_csv(tmp_path / "source.csv")
    result = create_manifest_v2(source, tmp_path / "v2.csv", tmp_path / "v2.json", seed=41)
    rows = pd.read_csv(tmp_path / "v2.csv")
    meta = result["metadata"]
    assert meta["pairwise_group_intersections"] == {
        "train_validation": 0,
        "train_test": 0,
        "validation_test": 0,
    }
    assert rows.groupby("group_key_sha256").assigned_split.nunique().max() == 1
    assert (rows[rows.assigned_split == "validation"].groupby("group_key_sha256").size() > 1).any()
    assert (rows[rows.assigned_split == "test"].groupby("group_key_sha256").size() > 1).any()
    mixed = rows.groupby("group_key_sha256").original_label.nunique()
    mixed_hashes = set(mixed[mixed > 1].index)
    assert len(mixed_hashes) == 60
    assert all(rows.loc[rows.group_key_sha256 == group_hash, "assigned_split"].nunique() == 1 for group_hash in mixed_hashes)


def test_v2_largest_group_policy_keeps_over_threshold_group_in_train():
    groups = {
        "ordinary-a": Counter({0: 2}),
        "ordinary-b": Counter({1: 2}),
        "ordinary-c": Counter({0: 2}),
        "ordinary-d": Counter({1: 2}),
        "large": Counter({0: 8, 1: 4}),
    }
    assignment, details = assign_groups_v2(groups, seed=9, train_only_threshold=7)
    assert assignment["large"] == "train"
    assert details["train_only_threshold_samples"] == 7
    assert details["train_only_group_count"] == 1
    assert details["train_only_sample_count"] == 12

