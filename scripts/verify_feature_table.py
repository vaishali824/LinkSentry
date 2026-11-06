"""Verify feature-table provenance and identity alignment with the frozen manifest."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd

DEFAULT_TABLE = Path("data/processed/features_123e1a35.csv")
DEFAULT_METADATA = Path("data/processed/features_123e1a35.metadata.json")
DEFAULT_MANIFEST = Path("data/splits/frozen/frozen_domain_split_manifest_v2.csv")


def verify_feature_table(table_path: Path, metadata_path: Path, manifest_path: Path) -> dict:
    failures: list[str] = []
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    actual_hash = hashlib.sha256(table_path.read_bytes()).hexdigest()
    if actual_hash != metadata.get("feature_table_sha256"):
        failures.append("feature table SHA-256 differs from metadata")
    table = pd.read_csv(table_path, dtype={"sample_id": "string"})
    if len(table) != metadata.get("row_count"):
        failures.append("row count differs from metadata")
    if list(table.columns) != metadata.get("column_names_and_order"):
        failures.append("column names/order differ from metadata")
    if any(column.casefold() in {"url", "raw_url"} for column in table.columns):
        failures.append("forbidden URL column is present")
    if "sample_id" not in table.columns:
        failures.append("sample_id column is missing")
        table_ids: list[str] = []
    else:
        table_ids = table["sample_id"].dropna().astype(str).tolist()
        if table["sample_id"].isna().any():
            failures.append("sample_id contains missing values")
        if len(table_ids) != len(set(table_ids)):
            failures.append("sample_id contains duplicates")
    manifest = pd.read_csv(manifest_path, usecols=["sample_id"], dtype={"sample_id": "string"})
    manifest_ids = manifest["sample_id"].dropna().astype(str).tolist()
    if manifest["sample_id"].isna().any() or len(manifest_ids) != len(set(manifest_ids)):
        failures.append("manifest sample IDs are missing or duplicated")
    if set(table_ids) != set(manifest_ids):
        failures.append("feature table sample IDs differ from frozen manifest")
    return {
        "ok": not failures,
        "table": str(table_path),
        "metadata": str(metadata_path),
        "manifest": str(manifest_path),
        "sha256": actual_hash,
        "rows": len(table),
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--table", type=Path, default=DEFAULT_TABLE)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args()
    try:
        result = verify_feature_table(args.table, args.metadata, args.manifest)
    except Exception as exc:
        result = {"ok": False, "failures": [f"verification error: {type(exc).__name__}: {exc}"]}
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
