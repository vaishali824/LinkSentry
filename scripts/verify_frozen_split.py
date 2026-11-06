"""Verify the frozen v2 manifest checksum and group separation."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import pandas as pd

DEFAULT_MANIFEST = Path("data/splits/frozen/frozen_domain_split_manifest_v2.csv")
DEFAULT_METADATA = Path("data/splits/frozen/frozen_manifest_metadata_v2.json")
REQUIRED_SPLITS = {"train", "validation", "test"}


def verify_frozen_manifest(manifest_path: Path, metadata_path: Path) -> dict:
    """Return measured checks; `ok` is false on any integrity mismatch."""
    failures: list[str] = []
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    actual_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    expected_hash = metadata.get("frozen_manifest_sha256")
    if metadata.get("status") != "FROZEN":
        failures.append("metadata status is not FROZEN")
    if not expected_hash or actual_hash != expected_hash:
        failures.append("manifest SHA-256 does not match frozen metadata")

    frame = pd.read_csv(manifest_path, dtype={"group_key_sha256": "string"})
    required_columns = {"group_key_sha256", "assigned_split", "sample_id"}
    missing_columns = sorted(required_columns - set(frame.columns))
    if missing_columns:
        failures.append(f"required columns are missing: {missing_columns}")
        overlaps = {"train_validation": 0, "train_test": 0, "validation_test": 0}
        quarantined_rows = -1
        blank_group_rows = -1
        split_counts = {}
        multi_split_groups = -1
    else:
        valid_splits = frame["assigned_split"].isin(REQUIRED_SPLITS)
        quarantined_rows = int((~valid_splits).sum())
        if quarantined_rows:
            failures.append(f"manifest has {quarantined_rows} quarantined or unknown-split rows")
        blank = frame["group_key_sha256"].isna() | (frame["group_key_sha256"].str.len() == 0)
        blank_group_rows = int(blank.sum())
        if blank_group_rows:
            failures.append(f"manifest has {blank_group_rows} blank group keys")
        group_splits = frame.groupby("group_key_sha256")["assigned_split"].nunique()
        multi_split_groups = int((group_splits > 1).sum())
        if multi_split_groups:
            failures.append(f"{multi_split_groups} group keys appear in multiple splits")
        group_sets = {
            split: set(frame.loc[frame["assigned_split"] == split, "group_key_sha256"].dropna().astype(str))
            for split in ("train", "validation", "test")
        }
        overlaps = {
            "train_validation": len(group_sets["train"] & group_sets["validation"]),
            "train_test": len(group_sets["train"] & group_sets["test"]),
            "validation_test": len(group_sets["validation"] & group_sets["test"]),
        }
        if any(overlaps.values()):
            failures.append(f"pairwise group overlap is nonzero: {overlaps}")
        split_counts = {split: int((frame["assigned_split"] == split).sum()) for split in ("train", "validation", "test")}

    return {
        "ok": not failures,
        "status": metadata.get("status"),
        "manifest": str(manifest_path),
        "metadata": str(metadata_path),
        "expected_sha256": expected_hash,
        "actual_sha256": actual_hash,
        "rows": int(len(frame)),
        "quarantined_rows": quarantined_rows,
        "blank_group_rows": blank_group_rows,
        "multi_split_groups": multi_split_groups,
        "pairwise_group_intersections": overlaps,
        "split_counts": split_counts,
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    args = parser.parse_args()
    try:
        result = verify_frozen_manifest(args.manifest, args.metadata)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
