"""Build N1 features from TRAIN and VALIDATION only; TEST remains sealed."""
from __future__ import annotations

import hashlib
import json
import platform
import argparse
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
import tldextract

from scripts.baseline_model_comparison import MANIFEST, TABLE
from src.linksentry.features.url_features import extract_features, PSL_SHA256, PSL_VERSION

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
FROZEN = ROOT / "data/splits/frozen/frozen_domain_split_manifest_v2.csv"
META_PATH = ROOT / "data/processed/features_123e1a35.metadata.json"
OUT = ROOT / "data/processed/features_neutralized_N1_123e1a35.csv"
OUT_META = OUT.with_suffix(".metadata.json")


def neutralize_url(url: str) -> str:
    """Canonicalize to https://<lowercase-host-with-leading-www-removed>/.

    Inputs not parseable by the extractor policy become the empty string. IPs are
    retained as host literals (IPv6 stays bracketed); punycode remains ASCII.
    """
    if not isinstance(url, str):
        return ""
    f = extract_features(url)
    if f["parse_failed"]:
        return ""
    parts = urlsplit(url)
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        return ""
    if host.startswith("www."):
        host = host[4:]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"https://{host}/"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(output: Path = OUT, metadata_output: Path | None = None) -> dict:
    metadata_output = metadata_output or output.with_suffix(".metadata.json")
    # The frozen manifest is filtered before constructing input IDs. TEST IDs and
    # TEST feature rows are never provided to the raw join or extractor.
    manifest = pd.read_csv(FROZEN, usecols=["sample_id", "assigned_split"], dtype={"sample_id": "string"})
    allowed = manifest.loc[manifest.assigned_split.isin(["train", "validation"]), ["sample_id", "assigned_split"]].copy()
    if allowed.sample_id.duplicated().any():
        raise ValueError("Duplicate allowed IDs in frozen manifest")
    allowed_ids = set(allowed.sample_id.astype(str))
    dataset_hash = _sha(RAW)
    # Reproduce the frozen feature builder's URL dedupe and sample-ID recipe.
    # Only URLs whose derived ID is in TRAIN/VALIDATION are retained for parsing.
    records = []
    source_row_index = 0
    for chunk in pd.read_csv(RAW, usecols=["URL"], dtype={"URL": "string"}, chunksize=20_000):
        for url in chunk.URL:
            if pd.isna(url):
                source_row_index += 1
                continue
            url = str(url)
            url_hash = hashlib.sha256(url.encode("utf-8", errors="surrogatepass")).hexdigest()
            sample_id = hashlib.sha256(f"{dataset_hash}:{source_row_index}:{url_hash}".encode()).hexdigest()
            if sample_id in allowed_ids:
                records.append((sample_id, url))
            source_row_index += 1
    urls_by_id = dict(records)
    if set(urls_by_id) != allowed_ids:
        raise ValueError(f"Raw source join mismatch: missing allowed IDs={len(allowed_ids-set(urls_by_id))}")
    joined = allowed.assign(URL=allowed.sample_id.map(urls_by_id))
    rows = []
    for row in joined.itertuples(index=False):
        canonical = neutralize_url(row.URL)
        rows.append({"sample_id": str(row.sample_id), "assigned_split": str(row.assigned_split),
                     **extract_features(canonical)})
    frame = pd.DataFrame(rows)
    if "URL" in frame.columns or "url" in frame.columns:
        raise AssertionError("Raw/canonical URL column must not be emitted")
    output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output, index=False, lineterminator="\n", float_format="%.17g")
    feature_meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    config_files = [ROOT / "config/brand_tokens.json", ROOT / "config/suspicious_tlds.json"]
    metadata = {
        "variant": "N1", "status": "TRAIN+VALIDATION only; TEST sealed",
        "neutralization": "https://<lowercase-host-with-leading-www-removed>/; userinfo, scheme, port, path, query, fragment removed",
        "parse_failure_policy": "empty canonical input; extractor emits parse_failed=true and documented zero structural defaults",
        "feature_table_sha256": _sha(output), "size_bytes": output.stat().st_size,
        "row_count": len(frame), "columns": list(frame.columns),
        "frozen_manifest_sha256": _sha(FROZEN), "raw_dataset_sha256": _sha(RAW),
        "source_feature_table_sha256": _sha(TABLE), "extractor": "src/linksentry/features/url_features.py",
        "tldextract_version": tldextract.__version__, "psl_snapshot_version": PSL_VERSION,
        "psl_snapshot_sha256": PSL_SHA256, "python_version": platform.python_version(),
        "pandas_version": pd.__version__, "numpy_version": __import__("numpy").__version__,
        "config_sha256": {p.name: _sha(p) for p in config_files},
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "regeneration_byte_for_byte_check": "not yet independently regenerated",
        "source_feature_metadata": {"manifest_sha256": feature_meta.get("frozen_manifest_sha256")},
        "zero_variance_columns": [],
    }
    metadata_output.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--metadata", type=Path, default=None)
    args = parser.parse_args()
    print(json.dumps(build(args.output, args.metadata), indent=2))
