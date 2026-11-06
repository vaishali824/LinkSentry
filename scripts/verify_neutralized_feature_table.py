"""Verify N1 hash, schema, split boundary, and frozen TRAIN/VALIDATION ID set."""
from __future__ import annotations
import hashlib, json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "data/processed/features_neutralized_N1_123e1a35.csv"
META = TABLE.with_suffix(".metadata.json")
MANIFEST = ROOT / "data/splits/frozen/frozen_domain_split_manifest_v2.csv"

def verify(table_path: Path = TABLE, metadata_path: Path = META, manifest_path: Path = MANIFEST) -> dict:
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != meta["frozen_manifest_sha256"]:
        raise ValueError("N1 frozen-manifest checksum mismatch")
    digest = hashlib.sha256(table_path.read_bytes()).hexdigest()
    if digest != meta["feature_table_sha256"]:
        raise ValueError("N1 feature-table SHA-256 mismatch")
    frame = pd.read_csv(table_path, dtype={"sample_id":"string"})
    if len(frame) != meta["row_count"]:
        raise ValueError("N1 row count mismatch")
    if list(frame.columns) != meta["columns"]:
        raise ValueError("N1 column schema mismatch")
    if any(c.casefold() in {"url", "raw_url", "canonical_url"} for c in frame.columns):
        raise ValueError("Forbidden URL column")
    if frame.sample_id.duplicated().any():
        raise ValueError("Duplicate N1 sample IDs")
    if not frame.assigned_split.isin(["train", "validation"]).all():
        raise ValueError("Non-train/validation row in N1 table")
    manifest = pd.read_csv(manifest_path, usecols=["sample_id", "assigned_split"], dtype={"sample_id":"string"})
    expected = set(manifest.loc[manifest.assigned_split.isin(["train", "validation"]), "sample_id"].astype(str))
    actual = set(frame.sample_id.astype(str))
    if actual != expected:
        raise ValueError("N1 IDs do not match frozen TRAIN/VALIDATION IDs")
    return {"ok": True, "sha256": digest, "rows": len(frame), "columns": list(frame.columns), "test_rows": 0,
            "regeneration": meta.get("regeneration_byte_for_byte_check")}

if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
