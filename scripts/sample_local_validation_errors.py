"""Optional local-only URL review for random 50 HGB false negatives and false positives.

Do not run for committed reports. Output contains raw URLs and is gitignored.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path

import pandas as pd

from scripts.baseline_model_comparison import MANIFEST, ROOT, SEED
from scripts.shortcut_surface_analysis import RAW, reject_test_ids_in_raw_join


def sample_local_errors(results_path: Path, raw_path: Path, output_path: Path) -> int:
    result=json.loads(results_path.read_text(encoding="utf-8"))
    errors=result["errors_hgb_at_0_5"]
    rng=random.Random(SEED)
    fn=errors["false_negatives_phishing_sample_ids"]
    fp=errors["false_positives_legitimate_sample_ids"]
    chosen_fn=rng.sample(fn,min(50,len(fn)))
    chosen_fp=rng.sample(fp,min(50,len(fp)))
    requested=set(chosen_fn+chosen_fp)
    manifest=pd.read_csv(MANIFEST,usecols=["sample_id","url_sha256","group_key_sha256","assigned_split"],
                         dtype={"sample_id":"string","url_sha256":"string","group_key_sha256":"string"})
    test_ids=set(manifest.loc[manifest.assigned_split=="test","sample_id"].astype(str))
    reject_test_ids_in_raw_join(requested,test_ids)
    val=manifest.loc[manifest.sample_id.astype(str).isin(requested)]
    if len(val)!=len(requested) or not val.assigned_split.eq("validation").all():
        raise ValueError("Local error input must contain validation IDs only.")
    hash_to_id=val.set_index("url_sha256")["sample_id"].astype(str).to_dict()
    found={}
    for chunk in pd.read_csv(raw_path,usecols=["URL","label"],chunksize=5000,low_memory=False):
        urls=chunk.URL.astype(str)
        hashes=urls.map(lambda u:hashlib.sha256(u.encode("utf-8",errors="surrogatepass")).hexdigest())
        for pos in hashes[hashes.isin(hash_to_id)].index:
            url_hash=hashes.loc[pos]; sample_id=hash_to_id[url_hash]
            if sample_id in requested and sample_id not in found:
                found[sample_id]={"sample_id":sample_id,
                    "error_type":"false_negative" if sample_id in chosen_fn else "false_positive",
                    "URL":urls.loc[pos],"group_key_sha256":str(val.loc[val.sample_id.astype(str)==sample_id,"group_key_sha256"].iloc[0])}
    if set(found)!=requested:
        raise ValueError(f"Could not join selected IDs: missing={len(requested-set(found))}")
    output_path.parent.mkdir(parents=True,exist_ok=True)
    pd.DataFrame(found.values()).to_csv(output_path,index=False,lineterminator="\n",encoding="utf-8")
    return len(found)


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results",type=Path,default=ROOT/"reports/shortcut_analysis_validation.json")
    parser.add_argument("--raw-csv",type=Path,default=RAW)
    parser.add_argument("--output",type=Path,default=ROOT/"data/local_only/validation_error_sample_50.csv")
    args=parser.parse_args()
    count=sample_local_errors(args.results,args.raw_csv,args.output)
    print(f"Wrote {count} local-only validation URL examples to {args.output}; do not commit.")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
