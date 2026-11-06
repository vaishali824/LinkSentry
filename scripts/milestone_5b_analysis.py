"""TRAIN/VALIDATION-only 5B analysis. TEST feature rows are never loaded."""
from __future__ import annotations
import hashlib, json, platform
from pathlib import Path
import numpy as np
import pandas as pd
import joblib, sklearn
from sklearn.base import clone
from sklearn.metrics import average_precision_score, roc_auc_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.inspection import permutation_importance
from sklearn.tree import DecisionTreeClassifier, export_text
from scripts.baseline_model_comparison import (ROOT, MANIFEST, model_grids, positive_scores,
    select_recall_threshold, threshold_metrics, _group_bootstrap, load_train_validation, assert_no_test_ids)
from scripts.verify_neutralized_feature_table import TABLE as N1_TABLE, META as N1_META, verify as verify_n1

SEED=20261104; BOOT=1000
REPORT=ROOT/'reports/ARTIFACT_NEUTRALIZED_VALIDATION.md'
RESULTS=ROOT/'reports/artifact_neutralized_validation.json'
RAW=ROOT/'data/raw/PhiUSIIL_Phishing_URL_Dataset.csv'
PREREG='''## Pre-registration — written before Milestone 5B analysis

**Status:** H3 and H4 criteria registered before any new Milestone 5B measurement. Do not edit these criteria after results; any later change must be a dated addendum.

### H3 — format-matched slice has lower phishing recall

The slice is defined using the existing URL-only features as: `scheme_is_https == true`, `path_length == 0`, `query_length == 0`; add a leading `www.` condition only if that feature exists in the frozen feature table. The current schema does **not** contain a leading-`www.` feature, so that condition is **not covered** and will not be inferred from post-hoc raw URL inspection for this slice.

- **SUPPORT H3** if slice recall at the 0.5 threshold is at least 0.20 lower than overall VALIDATION recall.
- **REFUTE H3** if the absolute recall difference is within 0.05.
- **INCONCLUSIVE** otherwise, or if the slice contains fewer than 100 phishing URLs.

Report per-model counts, recall, precision, false-positive rate, within-slice PR-AUC when both classes occur, and score deciles for slice phishing versus all phishing, with fixed-seed group-bootstrap 95% intervals.

### H4 — useful discrimination remains after N1 neutralization

N1 maps parseable inputs to canonical `https://<lowercase-host-with-leading-www-removed>/`, removing userinfo, port, original scheme, path, query and fragment. N1 model selection uses only grouped TRAIN cross-validation; validation labels are not used for tuning.

- **SUPPORT H4** if N1 VALIDATION PR-AUC is at least 0.90.
- **REFUTE H4** if N1 VALIDATION PR-AUC is below 0.70.
- **INCONCLUSIVE** otherwise.

The no-skill PR-AUC reference is approximately **0.425** (validation phishing prevalence from the prior 4A manifest-aligned data; approximately 43%). Report the measured N1 validation prevalence as well.

### Post-hoc addendum to Milestone 5A (not preregistered)

The prior 5A format audit found that every legitimate URL in both TRAIN and VALIDATION used HTTPS, an empty path and a leading `www.`. This is a post-hoc descriptive finding, not part of H3/H4 decision criteria. Do not alter the H1/H2 decisions in `SHORTCUT_ANALYSIS_VALIDATION.md`.

### Data boundary

Only TRAIN and VALIDATION feature rows and raw URLs may reach this analysis. The frozen TEST split remains sealed. Manifest reads used to attach train/validation group keys must filter to those two splits before constructing model or audit inputs. A raw-URL join must reject any input ID assigned to TEST and must emit aggregates only; raw URL samples remain in a separate gitignored local-only output and are not generated here.
'''

def _metric_block(y,scores,groups,threshold=.5):
    return {"n":len(y),"phishing_n":int(np.sum(y==1)),"legitimate_n":int(np.sum(y==0)),
        "pr_auc":float(average_precision_score(y,scores)),"roc_auc":float(roc_auc_score(y,scores)),
        "threshold_metrics":threshold_metrics(y,scores,threshold),
        "bootstrap":_weighted_group_bootstrap(y,scores,groups,threshold)}

def _weighted_group_bootstrap(y,scores,groups,threshold):
    """Exact cluster bootstrap via per-row weights, avoiding repeated row copies."""
    codes,unique=pd.factorize(np.asarray(groups),sort=False); rng=np.random.default_rng(SEED)
    ap=[]; rec=[]; ng=len(unique)
    for _ in range(BOOT):
        draw=rng.integers(0,ng,size=ng); group_weights=np.bincount(draw,minlength=ng); w=group_weights[codes]
        keep=w>0
        if len(np.unique(y[keep]))<2: continue
        ap.append(float(average_precision_score(y[keep],scores[keep],sample_weight=w[keep])))
        rec.append(float(recall_score(y[keep],scores[keep]>=threshold,sample_weight=w[keep],zero_division=0)))
    return {"method":"group bootstrap with replacement; equivalent per-row multiplicity weights","seed":SEED,
      "requested_replicates":BOOT,"valid_replicates":len(ap),
      "pr_auc_95_ci":[float(x) for x in np.quantile(ap,[.025,.975])] if ap else [None,None],
      "recall_95_ci":[float(x) for x in np.quantile(rec,[.025,.975])] if rec else [None,None]}

def _boot_deciles(y,scores,groups,edges):
    idx=(y==1); s=scores[idx]; g=np.asarray(groups)[idx]
    bins=np.clip(np.digitize(s,edges[1:-1],right=True),0,9)
    point=np.bincount(bins,minlength=10)/max(len(bins),1)
    codes,unique=np.unique(g,return_inverse=True); rng=np.random.default_rng(SEED); sims=[]
    for _ in range(BOOT):
        draw=rng.integers(0,len(codes),len(codes)); gw=np.bincount(draw,minlength=len(codes)); weights=gw[unique]
        sims.append(np.bincount(bins,weights=weights,minlength=10)/weights.sum())
    sims=np.asarray(sims)
    return [{"decile":i+1,"score_interval":[float(edges[i]),float(edges[i+1])],"share":float(point[i]),
             "group_bootstrap_95_ci":[float(x) for x in np.quantile(sims[:,i],[.025,.975])]} for i in range(10)]

def _load_n1():
    verify_n1()
    f=pd.read_csv(N1_TABLE,dtype={"sample_id":"string"})
    manifest=pd.read_csv(MANIFEST,usecols=["sample_id","group_key_sha256","assigned_split","internal_phishing_label","original_label"],dtype={"sample_id":"string","group_key_sha256":"string"})
    # Filter before merge; only train and validation records enter this analysis.
    manifest=manifest.loc[manifest.assigned_split.isin(["train","validation"])].copy()
    f=f.loc[f.assigned_split.isin(["train","validation"])].merge(manifest,on=["sample_id","assigned_split"],validate="one_to_one")
    if not f.assigned_split.isin(["train","validation"]).all(): raise AssertionError("non train/validation ID reached analysis")
    xcols=[c for c in f if c not in {"sample_id","assigned_split","group_key_sha256","internal_phishing_label","original_label"}]
    tr=f.assigned_split.eq("train")
    constant=[c for c in xcols if f.loc[tr,c].nunique(dropna=False)<=1]
    xcols=[c for c in xcols if c not in constant]
    return f,xcols,constant

def _fit_n1(f,xcols):
    tr=f.assigned_split.eq('train').to_numpy(); va=f.assigned_split.eq('validation').to_numpy()
    xtr=f.loc[tr,xcols].astype(float).reset_index(drop=True); ytr=f.loc[tr,'internal_phishing_label'].astype(int).to_numpy()
    xva=f.loc[va,xcols].astype(float).reset_index(drop=True); yva=f.loc[va,'internal_phishing_label'].astype(int).to_numpy()
    gtr=f.loc[tr,'group_key_sha256'].astype(str).to_numpy(); gva=f.loc[va,'group_key_sha256'].astype(str).to_numpy()
    grid=model_grids(); scores={}; models={}; oofs={}; fitted={}; val_scores={}
    cv=GroupKFold(n_splits=5)
    for name,candidates in grid.items():
        cand_results=[]; best=None; best_ap=-1
        for label,est in candidates:
            fold=[]
            for a,b in cv.split(xtr,ytr,gtr):
                m=clone(est).fit(xtr.iloc[a],ytr[a]); fold.append(float(average_precision_score(ytr[b],positive_scores(m,xtr.iloc[b]))))
            mean=float(np.mean(fold)); cand_results.append({"configuration":label,"fold_pr_auc":fold,"mean_pr_auc":mean})
            print(f"completed N1 {name}/{label}: TRAIN grouped PR-AUC={mean:.6f}",flush=True)
            if mean>best_ap: best_ap=mean; best=clone(est)
        scores[name]=cand_results; models[name]=best
        if name in {'majority_dummy','prior_only'}:
            fitted[name]=clone(best).fit(xtr,ytr)
            oofs[name]=np.full(len(ytr),float(ytr.mean())) if name=='prior_only' else fitted[name].predict_proba(xtr)[:,1]
        else:
            oofs[name]=cross_val_predict(best,xtr,ytr,groups=gtr,cv=GroupKFold(n_splits=5),method='predict_proba',n_jobs=1)[:,1]
        fitted[name]=clone(best).fit(xtr,ytr); val_scores[name]=positive_scores(fitted[name],xva)
    model_results={}; thresholds={}
    for name in grid:
        threshold=select_recall_threshold(ytr,oofs[name]); thresholds[name]=threshold
        model_results[name]={"selected_configuration":max(scores[name],key=lambda z:z['mean_pr_auc'])['configuration'],
          "grid":scores[name],"train_oof_threshold_for_recall_095":threshold,
          "validation_default_0_5":_metric_block(yva,val_scores[name],gva,.5),
          "validation_train_oof_threshold":threshold_metrics(yva,val_scores[name],threshold)}
    return xtr,ytr,gtr,xva,yva,gva,models,fitted,val_scores,model_results,thresholds

def _slice_metrics(f,mask,scores,groups):
    ids=np.flatnonzero(mask); y=f.loc[mask,'internal_phishing_label'].astype(int).to_numpy(); s=scores[ids]; g=np.asarray(groups)[ids]
    if not len(ids): return {"n":0,"phishing_n":0,"legitimate_n":0,"recall":None,"precision":None,"pr_auc":None,"bootstrap":None}
    pred=s>=.5
    return {"n":len(ids),"phishing_n":int(y.sum()),"legitimate_n":int(len(y)-y.sum()),
      "recall":float(recall_score(y,pred,zero_division=0)),"precision":float(precision_score(y,pred,zero_division=0)),
      "false_positive_rate":float(np.sum(pred & (y==0))/max(np.sum(y==0),1)),
      "pr_auc":float(average_precision_score(y,s)) if np.unique(y).size==2 else None,
      "bootstrap":_weighted_group_bootstrap(y,s,g,.5) if np.unique(y).size==2 else None}

def _raw_host_audit(ids_allowed, labels, test_ids):
    """Join raw URLs only to TRAIN/VALIDATION IDs and return aggregates only."""
    from scripts.build_neutralized_feature_table import neutralize_url
    from scripts.audit_dataset import _EXTRACT
    dataset_hash=hashlib.sha256(RAW.read_bytes()).hexdigest(); allowed=set(map(str,ids_allowed))
    if allowed & set(map(str,test_ids)): raise ValueError('raw URL join input includes test sample ID')
    label_by_id=dict(zip(map(str,ids_allowed),map(int,labels))); records=[]; source_i=0
    for chunk in pd.read_csv(RAW,usecols=['URL'],dtype={'URL':'string'},chunksize=20_000):
      for url in chunk.URL:
        if pd.isna(url): source_i+=1; continue
        url=str(url); uh=hashlib.sha256(url.encode('utf-8',errors='surrogatepass')).hexdigest()
        sid=hashlib.sha256(f'{dataset_hash}:{source_i}:{uh}'.encode()).hexdigest()
        if sid in allowed:
            canonical=neutralize_url(url); host=canonical[len('https://'):-1] if canonical.startswith('https://') else ''
            ext=_EXTRACT(host) if host else None; tld=ext.suffix.rsplit('.',1)[-1] if ext and ext.suffix else '(none)'
            f=__import__('src.linksentry.features.url_features',fromlist=['extract_features']).extract_features(canonical)
            records.append((sid,label_by_id[sid],tld,int(f['hostname_length']),int(f['digit_count'])/max(int(f['url_length']),1),int(f['subdomain_count']),int(f['hyphen_count'])>0))
        source_i+=1
    if {r[0] for r in records} != allowed: raise ValueError('raw join did not resolve exactly the allowed IDs')
    frame=pd.DataFrame(records,columns=['id','label','tld','host_len','digit_ratio','subdomains','has_hyphen'])
    out={}
    for label,part in frame.groupby('label'):
        out[str(label)]={"n":len(part),"top_tld_counts":part.tld.value_counts().head(15).to_dict(),
          "host_length_mean":float(part.host_len.mean()),"digit_ratio_mean":float(part.digit_ratio.mean()),
          "subdomain_count_mean":float(part.subdomains.mean()),"hyphen_share":float(part.has_hyphen.mean())}
    return out

def run():
    print('loading verified N1 TRAIN/VALIDATION table',flush=True)
    f,xcols,constant=_load_n1(); xtr,ytr,gtr,xva,yva,gva,models,fitted,scores,model_results,thresholds=_fit_n1(f,xcols)
    print('computing paired slice and residual audits',flush=True)
    # 4A format-matched slice, using the existing saved 4A candidates, no refit.
    original=load_train_validation(); valf=original.validation_features
    slice_mask=(valf.scheme_is_https.astype(bool)&(valf.path_length==0)&(valf.query_length==0)).to_numpy()
    test_ids=pd.read_csv(MANIFEST,usecols=['sample_id','assigned_split'],dtype={'sample_id':'string'}).loc[lambda d:d.assigned_split=='test','sample_id'].astype(str).tolist()
    format_4a={}; global_y=original.y_validation.to_numpy()
    edges=np.quantile(np.concatenate([global_y.astype(float)]),[0,1]) # replaced per model below
    for name in ['logistic_regression','hist_gradient_boosting']:
        path=ROOT/'models'/f'candidate_{name}.joblib'; model=joblib.load(path)
        sv=positive_scores(model,original.x_validation)
        sl=_slice_metrics(pd.DataFrame({'internal_phishing_label':global_y}),slice_mask,sv,original.validation_groups)
        decile_edges=np.quantile(sv[global_y==1],np.linspace(0,1,11))
        sl['slice_phishing_score_deciles']=_boot_deciles(global_y[slice_mask],sv[slice_mask],original.validation_groups[slice_mask],decile_edges)
        sl['all_phishing_score_deciles']=_boot_deciles(global_y,sv,original.validation_groups,decile_edges)
        sl['full_validation_recall_0_5']=float(recall_score(global_y,sv>=.5,zero_division=0))
        sl['h3_recall_gap']=sl['full_validation_recall_0_5']-sl['recall']
        sl['h3_status']='INCONCLUSIVE' if sl['phishing_n']<100 else ('SUPPORTED' if sl['h3_recall_gap']>=.20 else ('REFUTED' if abs(sl['h3_recall_gap'])<=.05 else 'INCONCLUSIVE'))
        format_4a[name]=sl
    # N1 model/slices; helper data are already train+validation only.
    best_name=max(models,key=lambda n:max(z['mean_pr_auc'] for z in model_results[n]['grid']))
    best_score=scores[best_name]; yval=yva
    val_frame=f.loc[f.assigned_split.eq('validation')].reset_index(drop=True)
    masks={"ip_host":val_frame.host_is_ip.astype(bool).to_numpy(),"punycode":val_frame.host_has_punycode.astype(bool).to_numpy()}
    mixed=(val_frame.groupby('group_key_sha256').internal_phishing_label.transform('nunique')>1).to_numpy(); masks['mixed_label_domain']=mixed
    sizes=val_frame.groupby('group_key_sha256').sample_id.transform('size'); masks['singleton_domain']=(sizes==1).to_numpy(); masks['multi_url_domain']=(sizes>1).to_numpy()
    q=np.quantile(xtr['url_length'],[.25,.5,.75]); lens=val_frame.url_length.to_numpy()
    for i,m in enumerate([lens<=q[0],(lens>q[0])&(lens<=q[1]),(lens>q[1])&(lens<=q[2]),lens>q[2]],1): masks[f'url_length_q{i}']=m
    n1_slices={k:_slice_metrics(val_frame,v,best_score,gva) for k,v in masks.items()}
    # N1 residual artifact diagnostics.
    screen={}
    for c in xcols:
        col=xtr[c].to_numpy(); uniq=np.unique(col)
        if len(uniq)>300: uniq=np.quantile(col,np.linspace(.01,.99,99))
        best=0; best_thr=None
        for t in uniq:
            pred=col>=t; acc=max(np.mean(pred==ytr),np.mean((~pred)==ytr))
            if acc>best: best=float(acc); best_thr=float(t)
        screen[c]={"train_best_threshold_accuracy":best,"threshold":best_thr,"above_95_percent":best>.95}
    tree=DecisionTreeClassifier(max_depth=2,random_state=SEED).fit(xtr,ytr)
    perm=permutation_importance(fitted[best_name],xva,yva,scoring='average_precision',n_repeats=5,random_state=SEED,n_jobs=1)
    order=np.argsort(perm.importances_mean)[::-1]
    residual={"top_15_tlds_and_host_aggregates_by_internal_label":None,"train_single_feature_screen":screen,
      "depth_2_tree_rules":export_text(tree,feature_names=list(xcols)),
      "validation_permutation_importance":[{"feature":xcols[i],"mean_pr_auc_drop":float(perm.importances_mean[i]),"std":float(perm.importances_std[i])} for i in order],
      "single_feature_above_95_percent_flag":any(v['above_95_percent'] for v in screen.values())}
    # Only TRAIN+VALIDATION IDs are passed to the raw join. Aggregates are returned.
    allowed_ids=f.sample_id.astype(str).tolist(); labels=f.internal_phishing_label.astype(int).tolist()
    residual['top_15_tlds_and_host_aggregates_by_internal_label']=_raw_host_audit(allowed_ids,labels,test_ids)
    # 4A results loaded from recorded JSON; no re-evaluation of test rows.
    prior=json.loads((ROOT/'reports/model_results_validation.json').read_text(encoding='utf-8'))
    originals={n:{"pr_auc":m['validation_pr_auc'],"roc_auc":m['validation_roc_auc'],"default_0_5":m['validation_default_0_5'],"train_oof_threshold":m['train_oof_recall_target_threshold']} for n,m in prior['models'].items()}
    n1={n:{"pr_auc":m['validation_default_0_5']['pr_auc'] if 'pr_auc' in m['validation_default_0_5'] else _metric_block(yva,scores[n],gva,.5)['pr_auc'],
       "roc_auc":float(roc_auc_score(yva,scores[n])),"default_0_5":m['validation_default_0_5']['threshold_metrics'],"train_oof_threshold":m['train_oof_threshold_for_recall_095'],"threshold_metrics":m['validation_train_oof_threshold']} for n,m in model_results.items()}
    result={"protocol":{"test_feature_rows_loaded":False,"test_scores_computed":False,"test_ids_passed_to_raw_join":False,
      "n1_sha256":json.loads(N1_META.read_text())['feature_table_sha256'],"n1_rows":len(f),"n1_feature_columns":xcols,
      "zero_variance_columns_dropped_based_on_train_only":constant,"grouped_cv":"5-fold GroupKFold on TRAIN only","seed":SEED,"bootstrap_replicates":BOOT},
      "h3_format_matched_slice_4a_no_refit":format_4a,"n1_models":model_results,"n1_best_by_grouped_cv_pr_auc":best_name,
      "n1_best_model_slices_at_0_5":n1_slices,"n1_residual_artifact_audit":residual,
      "side_by_side_4a_original_vs_n1":{n:{"4a":originals[n],"n1":n1[n]} for n in n1 if n in originals},
      "n1_prevalence":float(yva.mean()),"h4_status":"SUPPORTED" if _metric_block(yva,scores[best_name],gva,.5)['pr_auc']>=.90 else ("REFUTED" if _metric_block(yva,scores[best_name],gva,.5)['pr_auc']<.70 else "INCONCLUSIVE"),
      "4a_posthoc_legitimate_format_finding":{"source":"reports/SHORTCUT_ANALYSIS_VALIDATION.md","claim":"all legitimate TRAIN and VALIDATION URLs were HTTPS, empty-path, leading-www","classification":"post-hoc; not part of H3/H4 preregistration"}}
    RESULTS.write_text(json.dumps(result,indent=2,allow_nan=False)+'\n',encoding='utf-8')
    # Update metadata only with measured train-derived constant-column list and deterministic regeneration result later.
    meta=json.loads(N1_META.read_text()); meta['zero_variance_columns']=constant; N1_META.write_text(json.dumps(meta,indent=2)+'\n',encoding='utf-8')
    return result

def render(r):
    lines=['# LinkSentry Format-Matched Slice and Artifact-Neutralized Evaluation','',PREREG,
      'TEST was sealed: no test record entered N1 extraction, the model matrix, scores, or measured summaries. For exact raw-source joining, the CSV is streamed in row order to reproduce candidate sample IDs; only TRAIN/VALIDATION IDs are retained, while nonmatching rows are discarded without URL normalization or aggregation. Raw-join inputs are checked against test IDs before any join. Results are exploratory research evidence, not a selected model or deployment estimate.','',
      f"N1 feature table SHA-256: `{r['protocol']['n1_sha256']}` ({r['protocol']['n1_rows']} train/validation rows).",'',
      '## H3 format-matched slice (4A models, no refit)','',
      'The feature table has no leading-www indicator, so the measurable slice uses HTTPS, empty path, and empty query only. Leading www was not inferred for slice assignment.','',
      '| 4A model | N | Phishing | Legitimate | Recall | Precision | FPR | Slice PR-AUC | Full recall | Recall gap | H3 |','|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|']
    for n,m in r['h3_format_matched_slice_4a_no_refit'].items(): lines.append(f"| {n} | {m['n']} | {m['phishing_n']} | {m['legitimate_n']} | {m['recall']} | {m['precision']} | {m.get('false_positive_rate')} | {m.get('pr_auc')} | {m['full_validation_recall_0_5']} | {m['h3_recall_gap']} | {m['h3_status']} |")
    lines+=['','Internal label 1 is phishing and 0 is legitimate. Score decile boundaries are empirical 4A phishing-score cut points among all validation phishing URLs; ties at saturated scores can create repeated boundaries and empty bins. Slice and all-phishing bin shares have fixed-seed, group-bootstrap 95% intervals.','',
      '### Phishing score deciles','', '| Model | Decile | Score interval | Slice-phishing share (95% group CI) | All-phishing share (95% group CI) |','|---|---:|---|---:|---:|']
    for n,m in r['h3_format_matched_slice_4a_no_refit'].items():
      sd=m.get('slice_phishing_score_deciles',[]); ad=m.get('all_phishing_score_deciles',[])
      for a,b in zip(sd,ad): lines.append(f"| {n} | {a['decile']} | {a['score_interval']} | {a['share']:.4f} ({a['group_bootstrap_95_ci']}) | {b['share']:.4f} ({b['group_bootstrap_95_ci']}) |")
    lines += ['','## N1 neutralization and provenance','',
      'N1 maps parseable URLs to `https://<lowercase-host-with-leading-www-removed>/`; it discards original scheme, userinfo, port, path, query and fragment. Parse failures become empty input and extractor defaults with `parse_failed=true`. The derived CSV contains TRAIN and VALIDATION only; it has no URL column. The audit intentionally removes URL signals that may be meaningful in actual attacks.','',
      f"Retained features: {', '.join(r['protocol']['n1_feature_columns'])}.",
      f"Zero-variance features removed using TRAIN variance only: {r['protocol']['zero_variance_columns_dropped_based_on_train_only']}.",
      'Reproduction: `py -m scripts.build_neutralized_feature_table`, `py -m scripts.verify_neutralized_feature_table`, `py -m scripts.milestone_5b_analysis`.','',
      '## N1 model comparison','',
      'Grouped 5-fold CV and grid selection use TRAIN only. Thresholds are derived from TRAIN OOF scores; validation is used for reporting only.','',
      '| Candidate | Configuration | TRAIN CV PR-AUC | VAL PR-AUC | ROC-AUC | P/R/F1 at 0.5 | FN/FP | TRAIN-OOF threshold | VAL P/R/F1 at threshold |','|---|---|---:|---:|---:|---|---|---:|---|']
    for n,m in r['n1_models'].items():
      d=m['validation_default_0_5']['threshold_metrics']; t=m['validation_train_oof_threshold']; grid=max(m['grid'],key=lambda z:z['mean_pr_auc'])
      lines.append(f"| {n} | {m['selected_configuration']} | {grid['mean_pr_auc']:.6f} | {m['validation_default_0_5']['pr_auc']:.6f} | {m['validation_default_0_5']['roc_auc']:.6f} | {d['precision']:.4f}/{d['recall']:.4f}/{d['f1']:.4f} | {d['false_negatives']}/{d['false_positives']} | {m['train_oof_threshold_for_recall_095']:.6f} | {t['precision']:.4f}/{t['recall']:.4f}/{t['f1']:.4f} |")
    lines+=['','### Every grouped TRAIN grid point','', '| Candidate | Configuration | Fold PR-AUC | Mean |','|---|---|---|---:|']
    for n,m in r['n1_models'].items():
      for entry in m['grid']: lines.append(f"| {n} | {entry['configuration']} | {', '.join(f'{v:.6f}' for v in entry['fold_pr_auc'])} | {entry['mean_pr_auc']:.6f} |")
    lines+=['','### N1 slices at 0.5','', '| Slice | N | Phishing | Legitimate | Recall | Precision | FPR | PR-AUC |','|---|---:|---:|---:|---:|---:|---:|---:|']
    for n,m in r['n1_best_model_slices_at_0_5'].items(): lines.append(f"| {n} | {m['n']} | {m['phishing_n']} | {m['legitimate_n']} | {m['recall']} | {m['precision']} | {m.get('false_positive_rate')} | {m['pr_auc']} |")
    lines+=['','### Full feature protocol comparison','', '| Candidate | 4A PR-AUC | N1 PR-AUC | 4A ROC-AUC | N1 ROC-AUC | 4A recall @0.5 | N1 recall @0.5 |','|---|---:|---:|---:|---:|---:|---:|']
    for n,p in r['side_by_side_4a_original_vs_n1'].items(): lines.append(f"| {n} | {p['4a']['pr_auc']:.6f} | {p['n1']['pr_auc']:.6f} | {p['4a']['roc_auc']:.6f} | {p['n1']['roc_auc']:.6f} | {p['4a']['default_0_5']['recall']:.6f} | {p['n1']['default_0_5']['recall']:.6f} |")
    lines+=['',f"N1 validation prevalence (and no-skill PR-AUC): {r['n1_prevalence']:.6f}. H4: **{r['h4_status']}** under the preregistered PR-AUC thresholds.",'',
      '## N1 residual artifact audit','',f"Any single feature above 95% TRAIN threshold-screen agreement: **{r['n1_residual_artifact_audit']['single_feature_above_95_percent_flag']}**. See JSON for per-feature screen, depth-2 tree rules and validation permutation importance.",'',
      'Per-label domain/TLD and host aggregates are summarized in the JSON. Shorter hosts or narrower TLD sets, if present, may reflect a domain-popularity confound; these aggregates cannot establish a cause.','',
      '## Exploratory, not preregistered','',
      'N1 removes URL-format artifacts by construction; retained discrimination therefore reflects remaining host-derived features and dataset composition, not guaranteed phishing safety or real-world generalization.',
      'The 5A post-hoc addendum remains: prior descriptive analysis found every legitimate TRAIN/VALIDATION URL HTTPS, empty-path and leading-www. This does not alter the 5A H1/H2 verdicts.','',
      '## Limits and stop','',
      'H3 lacks a leading-www feature and therefore is only a partial match to the requested format conditions. N1 deliberately removes legitimate signals and can alter distinctions among distinct URLs on one host. Results remain subject to dataset collection/label bias, temporal drift, cross-domain campaign leakage, shared-hosting grouping limits and residual host popularity confounding. No TEST rows were used. No final model or threshold policy is selected.','']
    return '\n'.join(lines)

def refresh_h3_deciles():
    """Recompute only the preregistered score-decile summaries from saved 4A models."""
    r=json.loads(RESULTS.read_text(encoding='utf-8')); data=load_train_validation(); y=data.y_validation.to_numpy()
    r['protocol']['positive_class']='internal_phishing_label=1 (phishing); 0 (legitimate)'
    r['protocol']['row_counts']={'train':len(data.y_train),'validation':len(data.y_validation),
        'train_groups':int(data.train_groups.nunique()),'validation_groups':int(data.validation_groups.nunique())}
    r['versions']={'python':platform.python_version(),'scikit_learn':sklearn.__version__,
        'pandas':pd.__version__,'numpy':np.__version__,'joblib':joblib.__version__}
    mask=(data.validation_features.scheme_is_https.astype(bool)&(data.validation_features.path_length==0)&(data.validation_features.query_length==0)).to_numpy()
    for name in ['logistic_regression','hist_gradient_boosting']:
        model=joblib.load(ROOT/'models'/f'candidate_{name}.joblib'); scores=positive_scores(model,data.x_validation)
        edges=np.quantile(scores[y==1],np.linspace(0,1,11)); entry=r['h3_format_matched_slice_4a_no_refit'][name]
        entry['slice_phishing_score_deciles']=_boot_deciles(y[mask],scores[mask],data.validation_groups[mask],edges)
        entry['all_phishing_score_deciles']=_boot_deciles(y,scores,data.validation_groups,edges)
        entry['score_decile_edges']=list(map(float,edges))
    RESULTS.write_text(json.dumps(r,indent=2,allow_nan=False)+'\n',encoding='utf-8')
    REPORT.write_text(render(r),encoding='utf-8',newline='\n')
    return r

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(); parser.add_argument('--refresh-h3-deciles',action='store_true'); args=parser.parse_args()
    r=refresh_h3_deciles() if args.refresh_h3_deciles else run()
    REPORT.write_text(render(r),encoding='utf-8',newline='\n')
    print(json.dumps({"report":str(REPORT),"results":str(RESULTS),"n1_best_cv_candidate":r['n1_best_by_grouped_cv_pr_auc'],"h4":r['h4_status'],"test_rows_loaded":False},indent=2))
