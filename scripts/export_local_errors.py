"""Locally join validation error sample IDs to raw URLs; output stays gitignored."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def export_errors(results_json: Path, raw_csv: Path, output_csv: Path) -> int:
    result = json.loads(results_json.read_text(encoding="utf-8"))
    wanted = result["validation_error_ids"]
    wanted_ids = set(wanted["false_negative_sample_ids"]) | set(wanted["false_positive_sample_ids"])
    if not wanted_ids:
        output_csv.parent.mkdir(parents=True, exist_ok=True)
        pd.DataFrame(columns=["sample_id", "error_type", "URL", "original_label"]).to_csv(output_csv, index=False)
        return 0
    dataset_hash = hashlib.sha256(raw_csv.read_bytes()).hexdigest()
    source = pd.read_csv(raw_csv, usecols=["URL", "label"], low_memory=False)
    source = source.reset_index(names="source_row_index").drop_duplicates("URL", keep="first")
    source["url_sha256"] = source["URL"].map(lambda x: _sha(str(x)))
    source["sample_id"] = source.apply(lambda row: _sha(
        f"{dataset_hash}:{int(row['source_row_index'])}:{row['url_sha256']}"), axis=1)
    source = source.loc[source.sample_id.isin(wanted_ids), ["sample_id", "URL", "label"]]
    false_negative = set(wanted["false_negative_sample_ids"])
    source["error_type"] = source.sample_id.map(lambda x: "false_negative" if x in false_negative else "false_positive")
    if set(source.sample_id.astype(str)) != wanted_ids:
        raise ValueError("Some validation error IDs could not be joined to raw source rows.")
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    source.rename(columns={"label": "original_label"})[["sample_id", "error_type", "URL", "original_label"]].to_csv(
        output_csv, index=False, lineterminator="\n", encoding="utf-8")
    return len(source)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=Path("reports/model_results_validation.json"))
    parser.add_argument("--raw-csv", type=Path, default=Path("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"))
    parser.add_argument("--output", type=Path, default=Path("data/local_only/validation_errors.csv"))
    args = parser.parse_args()
    count = export_errors(args.results, args.raw_csv, args.output)
    print(f"Wrote {count} local validation error rows to {args.output}; do not commit this gitignored file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
