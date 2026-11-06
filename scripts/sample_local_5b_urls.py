"""LOCAL ONLY. Not run in Milestone 5B; exports selected VALIDATION raw URLs.

The output is ignored under data/local_only/. Never commit or share that file.
Only validation IDs are joined; encountering a test ID in join input aborts.
"""
from __future__ import annotations
import hashlib, json
from pathlib import Path
import pandas as pd
import joblib
import numpy as np
from scripts.baseline_model_comparison import ROOT, MANIFEST, TABLE, FEATURE_META, feature_columns, assert_no_test_ids, positive_scores
from src.linksentry.features.url_features import extract_features

RAW=ROOT/'data/raw/PhiUSIIL_Phishing_URL_Dataset.csv'
OUT=ROOT/'data/local_only/m5b_validation_url_review.csv'
SEED=20261104

def main():
    manifest=pd.read_csv(MANIFEST,usecols=['sample_id','assigned_split'],dtype={'sample_id':'string'})
    test_ids=set(manifest.loc[manifest.assigned_split=='test','sample_id'].astype(str))
    val=manifest.loc[manifest.assigned_split=='validation','sample_id'].astype(str).tolist()
    val_set=set(val); assert_no_test_ids(val_set,test_ids)
    meta=json.loads(FEATURE_META.read_text()); feature_names=feature_columns(list(meta['column_names_and_order']))
    model=joblib.load(ROOT/'models/candidate_hist_gradient_boosting.joblib')
    dataset_hash=hashlib.sha256(RAW.read_bytes()).hexdigest(); records=[]; source_i=0
    for chunk in pd.read_csv(RAW,usecols=['URL'],dtype={'URL':'string'},chunksize=20_000):
      for url in chunk.URL:
        if pd.isna(url): source_i+=1; continue
        url=str(url); uh=hashlib.sha256(url.encode('utf-8',errors='surrogatepass')).hexdigest()
        sid=hashlib.sha256(f'{dataset_hash}:{source_i}:{uh}'.encode()).hexdigest()
        if sid in val_set:
            feat=extract_features(url); records.append((sid,url,feat))
        source_i+=1
    if {r[0] for r in records}!=val_set: raise ValueError('Raw join IDs differ from VALIDATION IDs')
    assert_no_test_ids([r[0] for r in records],test_ids)
    x=pd.DataFrame([r[2] for r in records])[feature_names].astype(float)
    y=pd.read_csv(TABLE,usecols=['sample_id','internal_phishing_label','assigned_split'],dtype={'sample_id':'string'})
    y=y.loc[y.assigned_split=='validation'].set_index('sample_id').internal_phishing_label.astype(int).to_dict()
    labels=np.asarray([y[r[0]] for r in records],dtype=int)
    scores=positive_scores(model,x); urls=[r[1] for r in records]
    features=[r[2] for r in records]
    fn=[i for i,(s,label) in enumerate(zip(scores,labels)) if label==1 and s<.5]
    matched=[i for i,(f,label) in enumerate(zip(features,labels)) if label==1 and f['scheme_is_https'] and f['path_length']==0 and f['query_length']==0]
    rng=np.random.default_rng(SEED)
    choose=lambda ix,n: list(rng.choice(ix,size=min(n,len(ix)),replace=False)) if ix else []
    output=[{'sample_id':records[i][0],'sample_type':'false_negative_at_0.5','url':urls[i]} for i in choose(fn,50)]
    output += [{'sample_id':records[i][0],'sample_type':'format_matched_slice_phishing','url':urls[i]} for i in choose(matched,50)]
    OUT.parent.mkdir(parents=True,exist_ok=True); pd.DataFrame(output).to_csv(OUT,index=False,lineterminator='\n')
    print(f'Wrote {len(output)} local-only rows to {OUT}')

if __name__=='__main__': main()
