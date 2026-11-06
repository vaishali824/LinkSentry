"""Build a URL-free feature table from the frozen split manifest and source CSV."""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

import pandas as pd

SRC_PATH = Path(__file__).resolve().parents[1] / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from linksentry.features import extract_features
from scripts.verify_frozen_split import DEFAULT_MANIFEST, DEFAULT_METADATA, verify_frozen_manifest

DEFAULT_SOURCE = Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv")
DEFAULT_OUTPUT_DIR = Path("data/processed")


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def build_feature_table(
    source_csv: Path,
    manifest_path: Path = DEFAULT_MANIFEST,
    metadata_path: Path = DEFAULT_METADATA,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> Path:
    verification = verify_frozen_manifest(manifest_path, metadata_path)
    if not verification["ok"]:
        raise ValueError(f"Frozen split verification failed: {verification['failures']}")
    frozen_meta = __import__("json").loads(metadata_path.read_text(encoding="utf-8"))
    dataset_hash = hashlib.sha256(source_csv.read_bytes()).hexdigest()
    if dataset_hash != frozen_meta.get("dataset_sha256"):
        raise ValueError("Raw CSV checksum does not match the frozen split metadata.")

    manifest = pd.read_csv(manifest_path, dtype={"sample_id": "string"})
    source = pd.read_csv(source_csv, usecols=["URL", "label"], low_memory=False)
    source["label"] = pd.to_numeric(source["label"], errors="raise").astype(int)
    if not source["label"].isin([0, 1]).all() or source["URL"].isna().any():
        raise ValueError("Source CSV contains missing URLs or labels outside {0, 1}.")

    conflicts = source.groupby("URL", sort=False)["label"].nunique()
    conflict_urls = set(conflicts[conflicts > 1].index.astype(str))
    if conflict_urls:
        raise ValueError("Source contains exact-URL label conflicts absent from the frozen source snapshot.")
    retained = source.reset_index(names="source_row_index").drop_duplicates("URL", keep="first")
    retained = retained[~retained["URL"].isin(conflict_urls)].copy()
    retained["url_sha256"] = retained["URL"].map(lambda url: _sha256_text(str(url)))
    retained["sample_id"] = retained.apply(
        lambda row: _sha256_text(f"{dataset_hash}:{int(row['source_row_index'])}:{row['url_sha256']}"), axis=1
    )
    retained["original_label"] = retained["label"].astype(int)
    retained["internal_phishing_label"] = retained["original_label"].map({0: 1, 1: 0}).astype(int)

    source_by_id = retained.set_index("sample_id", verify_integrity=True)
    manifest_ids = set(manifest["sample_id"].astype(str))
    source_ids = set(source_by_id.index.astype(str))
    if manifest_ids != source_ids:
        missing_source = len(manifest_ids - source_ids)
        missing_manifest = len(source_ids - manifest_ids)
        raise ValueError(f"Frozen manifest/source samples differ (missing source={missing_source}, missing manifest={missing_manifest}).")

    output_rows = []
    for row in manifest.itertuples(index=False):
        sample_id = str(row.sample_id)
        source_row = source_by_id.loc[sample_id]
        if int(row.original_label) != int(source_row["original_label"]):
            raise ValueError("Frozen label does not match the source sample.")
        if int(row.internal_phishing_label) != int(source_row["internal_phishing_label"]):
            raise ValueError("Frozen internal label mapping does not match the source sample.")
        output_rows.append({
            "sample_id": sample_id,
            "original_label": int(row.original_label),
            "internal_phishing_label": int(row.internal_phishing_label),
            "assigned_split": str(row.assigned_split),
            **extract_features(str(source_row["URL"])),
        })

    output = pd.DataFrame(output_rows)
    if "URL" in output.columns or "url" in {column.lower() for column in output.columns}:
        raise AssertionError("Raw URL column must never be written to the feature table.")
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    output_path = output_dir / f"features_{manifest_hash[:8]}.csv"
    output.to_csv(output_path, index=False, lineterminator="\n", encoding="utf-8")
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-csv", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    try:
        output_path = build_feature_table(args.source_csv, args.manifest, args.metadata, args.output_dir)
    except Exception as exc:
        print(f"Feature table build failed: {type(exc).__name__}: {exc}")
        return 1
    print(f"Feature table written (raw URLs omitted): {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
