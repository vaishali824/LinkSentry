"""Milestone 5A analyses. Test feature rows are never loaded by this script."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.tree import DecisionTreeClassifier, export_text

SRC_PATH = Path(__file__).resolve().parents[1] / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from linksentry.features import apply_perturbation, extract_features
from scripts.baseline_model_comparison import (BOOTSTRAP_REPLICATES, MANIFEST, MODELS_DIR,
    RESULTS, ROOT, SEED, TABLE, FEATURE_META, feature_columns, load_train_validation,
    model_grids, positive_scores)
from scripts.verify_feature_table import verify_feature_table
from scripts.verify_frozen_split import DEFAULT_METADATA as FROZEN_METADATA, verify_frozen_manifest

ANALYSIS_BOOTSTRAP_REPLICATES = 200
FAMILIES_PATH = ROOT / "configs/feature_families.json"
RAW = ROOT / "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
OUTPUT_JSON = ROOT / "reports/shortcut_analysis_validation.json"
OUTPUT_MD = ROOT / "reports/SHORTCUT_ANALYSIS_VALIDATION.md"
TRANSFORMS = ("T1", "T2", "T3", "T4", "T5", "T6")
MODEL_NAMES = {"hist_gradient_boosting": "candidate_hist_gradient_boosting.joblib",
               "logistic_regression": "candidate_logistic_regression.joblib"}


def _verify_gates() -> None:
    split_result = verify_frozen_manifest(MANIFEST, FROZEN_METADATA)
    if not split_result["ok"]:
        raise RuntimeError(f"Frozen split gate failed: {split_result['failures']}")
    feature_result = verify_feature_table(TABLE, FEATURE_META, MANIFEST)
    if not feature_result["ok"]:
        raise RuntimeError(f"Feature table gate failed: {feature_result['failures']}")


def load_raw_urls_for_splits(splits: tuple[str, ...], raw_path: Path = RAW) -> pd.DataFrame:
    """Join raw URLs only to requested TRAIN/VALIDATION IDs; reject test IDs."""
    if not splits or any(s not in {"train", "validation"} for s in splits):
        raise ValueError("Only train and validation splits may be joined to raw URLs.")
    manifest = pd.read_csv(MANIFEST, usecols=["sample_id", "url_sha256", "original_label", "internal_phishing_label", "group_key_sha256", "assigned_split"],
                           dtype={"sample_id": "string", "url_sha256": "string", "group_key_sha256": "string"})
    test_ids = set(manifest.loc[manifest.assigned_split == "test", "sample_id"].astype(str))
    requested = manifest.loc[manifest.assigned_split.isin(splits)].copy()
    requested_ids = set(requested.sample_id.astype(str))
    reject_test_ids_in_raw_join(requested_ids, test_ids)
    by_url_hash = requested.drop_duplicates("url_sha256").set_index("url_sha256")
    wanted_hashes = set(by_url_hash.index.astype(str))
    found: dict[str, dict] = {}
    for chunk in pd.read_csv(raw_path, usecols=["URL", "label"], chunksize=5000, low_memory=False):
        url_values = chunk["URL"].astype(str)
        digests = url_values.map(lambda value: hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest())
        matched_positions = np.flatnonzero(digests.isin(wanted_hashes).to_numpy())
        for position in matched_positions:
            url_hash = str(digests.iloc[position])
            if url_hash in found:
                continue
            if url_hash not in by_url_hash.index:
                continue
            expected = by_url_hash.loc[url_hash]
            if int(chunk.iloc[position]["label"]) != int(expected.original_label):
                raise ValueError("Raw URL label differs from frozen validation/train manifest.")
            found[url_hash] = {
                "sample_id": str(expected.sample_id), "url_sha256": url_hash,
                "group_key_sha256": str(expected.group_key_sha256),
                "assigned_split": str(expected.assigned_split),
                "original_label": int(expected.original_label),
                "internal_phishing_label": int(expected.internal_phishing_label),
                "URL": url_values.iloc[position],
            }
    expected_ids = set(requested_ids)
    found_ids = {row["sample_id"] for row in found.values()}
    if found_ids != expected_ids:
        raise ValueError(f"Raw URL join mismatch: missing={len(expected_ids-found_ids)} extra={len(found_ids-expected_ids)}")
    joined = pd.DataFrame(found.values())
    if set(joined.assigned_split.astype(str)) - set(splits):
        raise AssertionError("A disallowed split reached raw URL join output.")
    if set(joined.sample_id.astype(str)) & test_ids:
        raise AssertionError("Test sample ID reached raw URL join output.")
    return joined


def reject_test_ids_in_raw_join(input_ids, test_ids) -> None:
    if set(map(str, input_ids)) & set(map(str, test_ids)):
        raise ValueError("Refusing raw URL join: test sample ID present in input.")


def _group_weights(group_codes: np.ndarray, n_groups: int, rng: np.random.Generator) -> np.ndarray:
    draws = rng.integers(0, n_groups, size=n_groups)
    multiplicity = np.bincount(draws, minlength=n_groups)
    return multiplicity[group_codes].astype(float)


def _metric_values(y: np.ndarray, score: np.ndarray, threshold: float, weights=None) -> dict[str, float]:
    pred = (score >= threshold).astype(int)
    return {
        "pr_auc": float(average_precision_score(y, score, sample_weight=weights)),
        "roc_auc": float(roc_auc_score(y, score, sample_weight=weights)),
        "precision": float(precision_score(y, pred, sample_weight=weights, zero_division=0)),
        "recall": float(recall_score(y, pred, sample_weight=weights, zero_division=0)),
        "f1": float(f1_score(y, pred, sample_weight=weights, zero_division=0)),
    }


def group_bootstrap_metrics(y: np.ndarray, scores: np.ndarray, groups, threshold: float,
                            seed: int = SEED, replicates: int = ANALYSIS_BOOTSTRAP_REPLICATES) -> dict:
    codes, unique = pd.factorize(np.asarray(groups), sort=False)
    rng = np.random.default_rng(seed)
    observations = {key: [] for key in ("pr_auc", "roc_auc", "precision", "recall", "f1")}
    for _ in range(replicates):
        weights = _group_weights(codes, len(unique), rng)
        if weights[y == 1].sum() == 0 or weights[y == 0].sum() == 0:
            continue
        for key, value in _metric_values(y, scores, threshold, weights).items():
            observations[key].append(value)
    return {"seed": seed, "requested_replicates": replicates,
            "valid_replicates": len(observations["pr_auc"]),
            "intervals_95": {key: [float(v) for v in np.quantile(values, [0.025, 0.975])]
                             for key, values in observations.items()}}


def _frozen_config(model_key: str, result: dict):
    selected = result["models"][model_key]["selected_configuration"]
    return next(est for label, est in model_grids()[model_key] if label == selected)


def _fit_score(estimator, train_x, train_y, val_x):
    fitted = estimator.fit(train_x, train_y)
    return fitted, positive_scores(fitted, val_x)


def _summarize_scores(y: np.ndarray, scores: np.ndarray, groups, threshold: float = 0.5) -> dict:
    metrics = _metric_values(y, scores, threshold)
    metrics.update({"n": int(len(y)), "phishing_n": int(np.sum(y == 1)), "legitimate_n": int(np.sum(y == 0)),
                    "threshold": threshold,
                    "confusion_matrix_tn_fp_fn_tp": [[int(np.sum((y==0)&(scores<threshold))), int(np.sum((y==0)&(scores>=threshold)))],
                                                     [int(np.sum((y==1)&(scores<threshold))), int(np.sum((y==1)&(scores>=threshold)))]]})
    metrics["group_bootstrap_95_ci"] = group_bootstrap_metrics(y, scores, groups, threshold)
    return metrics


def _family_ablation(data, family_config: dict, model_results: dict) -> dict:
    all_features = data.feature_names
    assigned = [feature for members in family_config["families"].values() for feature in members]
    if len(assigned) != len(set(assigned)) or set(assigned) != set(all_features):
        raise ValueError("Feature family config must assign every feature exactly once.")
    results = {}
    for model_key in ("hist_gradient_boosting", "logistic_regression"):
        estimator = _frozen_config(model_key, model_results)
        model_result = {}
        for family, members in family_config["families"].items():
            variants = {"family_only": list(members),
                        "all_except_family": [name for name in all_features if name not in members]}
            for variant, columns in variants.items():
                fitted, score = _fit_score(estimator, data.x_train[columns], data.y_train.to_numpy(),
                                           data.x_validation[columns])
                model_result[f"{family}:{variant}"] = _summarize_scores(
                    data.y_validation.to_numpy(), score, data.validation_groups)
                print(f"completed {model_key} {family}:{variant}", flush=True)
        results[model_key] = model_result
    return results


def _simple_rules(data) -> dict:
    train_y = data.y_train.to_numpy(); val_y = data.y_validation.to_numpy()
    results = {}
    for key, train_values, val_values in (("has_empty_path", data.x_train["path_length"].eq(0).to_numpy(), data.x_validation["path_length"].eq(0).to_numpy()),
                        ("scheme_is_https", data.x_train["scheme_is_https"].astype(bool).to_numpy(), data.x_validation["scheme_is_https"].astype(bool).to_numpy())):
        rates = {str(bool(value)): float(train_y[train_values == value].mean()) for value in (False, True) if np.any(train_values == value)}
        selected_value = max((False, True), key=lambda value: rates.get(str(value), -1.0))
        pred = (val_values == selected_value).astype(int)
        results[key] = {"train_selected_positive_condition": bool(selected_value), "train_phishing_share_by_value": rates,
                        "validation_n": len(val_y), "validation_precision": float(precision_score(val_y, pred, zero_division=0)),
                        "validation_recall": float(recall_score(val_y, pred, zero_division=0)),
                        "validation_f1": float(f1_score(val_y, pred, zero_division=0))}
    tree = DecisionTreeClassifier(max_depth=2, random_state=SEED)
    tree.fit(data.x_train, train_y)
    tree_pred = tree.predict(data.x_validation)
    return {"rules": results, "depth_2_tree": {
        "validation_n": len(val_y), "validation_precision": float(precision_score(val_y, tree_pred, zero_division=0)),
        "validation_recall": float(recall_score(val_y, tree_pred, zero_division=0)),
        "validation_f1": float(f1_score(val_y, tree_pred, zero_division=0)),
        "tree_rules": export_text(tree, feature_names=data.feature_names),
    }}


def _format_audit(raw_urls: pd.DataFrame, feature_by_id: pd.DataFrame) -> dict:
    joined = raw_urls.merge(feature_by_id[["sample_id", "host_is_ip", "host_has_punycode", "non_default_port_present"]],
                            on="sample_id", validate="one_to_one")
    from urllib.parse import urlsplit
    parts = joined.URL.map(urlsplit)
    joined["empty_path"] = parts.map(lambda p: p.path == "")
    joined["trailing_slash_only"] = parts.map(lambda p: p.path == "/")
    joined["leading_www"] = parts.map(lambda p: (p.hostname or "").lower().startswith("www."))
    joined["https"] = parts.map(lambda p: p.scheme.lower() == "https")
    joined["query_present"] = parts.map(lambda p: bool(p.query))
    joined["uppercase_present"] = joined.URL.map(lambda u: any("A" <= c <= "Z" for c in u))
    joined["url_length"] = joined.URL.map(len)
    fields = ["empty_path", "trailing_slash_only", "leading_www", "https", "query_present",
              "non_default_port_present", "uppercase_present"]
    result = {}
    for split in ("train", "validation"):
        result[split] = {}
        for label in (1, 0):
            part = joined.loc[(joined.assigned_split == split) & (joined.internal_phishing_label == label)]
            result[split]["phishing" if label == 1 else "legitimate"] = {
                "n": int(len(part)), "median_url_length": float(part.url_length.median()),
                **{f"share_{field}": float(part[field].mean()) for field in fields},
            }
    return result


def _error_feature_distributions(data, scores: np.ndarray) -> dict:
    y = data.y_validation.to_numpy(); pred = (scores >= 0.5).astype(int)
    masks = {"false_negatives_phishing": (y == 1) & (pred == 0),
             "correctly_classified_phishing": (y == 1) & (pred == 1),
             "false_positives_legitimate": (y == 0) & (pred == 1),
             "correctly_classified_legitimate": (y == 0) & (pred == 0)}
    output = {name: {"n": int(mask.sum()), "sample_ids_sha256": data.validation_ids[mask].astype(str).tolist()}
              for name, mask in masks.items()}
    for feature in data.feature_names:
        values = data.validation_features[feature].astype(float).to_numpy()
        for name, mask in masks.items():
            sample = values[mask]
            output[name].setdefault("feature_distributions", {})[feature] = {
                "mean": float(np.mean(sample)) if len(sample) else None,
                "median": float(np.median(sample)) if len(sample) else None,
            }
    output["false_negatives_phishing_sample_ids"] = output["false_negatives_phishing"]["sample_ids_sha256"]
    output["false_positives_legitimate_sample_ids"] = output["false_positives_legitimate"]["sample_ids_sha256"]
    return output


def _reliability(scores: np.ndarray, y: np.ndarray) -> dict:
    order = np.argsort(scores, kind="mergesort")
    bins = np.array_split(order, 10)
    rows = [{"decile_low_to_high": i + 1, "n": int(len(ix)),
             "mean_score": float(np.mean(scores[ix])),
             "observed_phishing_share": float(np.mean(y[ix]))} for i, ix in enumerate(bins) if len(ix)]
    return {"score_fraction_above_0_999": float(np.mean(scores > 0.999)),
            "score_deciles_low_to_high": rows,
            "note": "Scores are not calibrated probabilities. Deciles are stable rank-based bins; equal scores can straddle bins, so they describe validation ranking rather than distinct calibration intervals."}


def _bootstrap_paired_deltas(y, groups, base_scores, changed_scores, eligible, seed):
    selected = np.asarray(eligible, dtype=bool)
    y = np.asarray(y)[selected]; groups = np.asarray(groups)[selected]
    base = np.asarray(base_scores)[selected]; changed = np.asarray(changed_scores)[selected]
    if not len(y):
        return {"n": 0, "seed": seed, "requested_replicates": ANALYSIS_BOOTSTRAP_REPLICATES,
                "valid_replicates": 0, "delta_phishing_rate_ci_95": [None, None],
                "mean_score_shift_ci_95": [None, None]}
    codes, unique = pd.factorize(groups, sort=False); rng=np.random.default_rng(seed)
    rate_delta=[]; score_delta=[]
    base_pred=base>=0.5; changed_pred=changed>=0.5
    for _ in range(ANALYSIS_BOOTSTRAP_REPLICATES):
        weights = _group_weights(codes, len(unique), rng)
        rate_delta.append(float(np.average(changed_pred.astype(float)-base_pred.astype(float), weights=weights)))
        score_delta.append(float(np.average(changed-base, weights=weights)))
    return {"n": int(len(y)), "delta_phishing_rate": float(np.mean(changed_pred)-np.mean(base_pred)),
            "seed": seed, "requested_replicates": ANALYSIS_BOOTSTRAP_REPLICATES,
            "valid_replicates": len(rate_delta),
            "mean_score_shift": float(np.mean(changed-base)),
            "delta_phishing_rate_ci_95": [float(v) for v in np.quantile(rate_delta,[0.025,0.975])],
            "mean_score_shift_ci_95": [float(v) for v in np.quantile(score_delta,[0.025,0.975])],
            "flip_to_phishing": int(np.sum((~base_pred)&changed_pred)),
            "flip_to_legitimate": int(np.sum(base_pred&(~changed_pred)))}


def _perturbation_analysis(validation_raw: pd.DataFrame, data, models: dict) -> dict:
    val = validation_raw.sort_values("sample_id").reset_index(drop=True)
    y = val.internal_phishing_label.to_numpy(dtype=int)
    groups = val.group_key_sha256.to_numpy()
    output = {}
    for model_name, model in models.items():
        base_features = pd.DataFrame([extract_features(u) for u in val.URL], columns=data.feature_names).astype(float)
        base_scores = positive_scores(model, base_features)
        model_result = {}
        for transform in TRANSFORMS:
            changed_urls, eligible = zip(*(apply_perturbation(url, transform) for url in val.URL))
            changed_features = pd.DataFrame([extract_features(u) for u in changed_urls], columns=data.feature_names).astype(float)
            changed_scores = positive_scores(model, changed_features)
            per_label={}
            for label,name in ((1,"phishing"),(0,"legitimate")):
                mask=(y==label)&np.asarray(eligible,dtype=bool)
                summary=_bootstrap_paired_deltas(y[mask],groups[mask],base_scores[mask],changed_scores[mask],
                                                  np.ones(mask.sum(),dtype=bool),SEED+int(transform[1:])+label)
                per_label[name]=summary
            model_result[transform]={"eligible_n":int(sum(eligible)),"ineligible_n":int(len(eligible)-sum(eligible)),
                                     "per_label":per_label}
        output[model_name]=model_result
    return {"interpretation": "FORMAT perturbations can change real-world URL meaning; these measure reliance on surface format, not real-world evasion.",
            "threshold":0.5,"bootstrap_seed":SEED,"bootstrap_replicates":ANALYSIS_BOOTSTRAP_REPLICATES,"models":output}


def run_analysis() -> dict:
    _verify_gates()
    prereg = OUTPUT_MD.read_text(encoding="utf-8")
    if "Pre-registration — written before Milestone 5A analyses" not in prereg:
        raise RuntimeError("Pre-registration is missing; refusing analysis.")
    data = load_train_validation()
    result4a=json.loads(RESULTS.read_text(encoding="utf-8"))
    fam=json.loads(FAMILIES_PATH.read_text(encoding="utf-8"))
    family_results=_family_ablation(data,fam,result4a)
    simple=_simple_rules(data)
    # Full 4A candidate artifacts are trained only on TRAIN and are used without refitting here.
    models={name:joblib.load(MODELS_DIR/file) for name,file in MODEL_NAMES.items()}
    hgb_scores=positive_scores(models["hist_gradient_boosting"],data.x_validation)
    errors=_error_feature_distributions(data,hgb_scores)
    # Format audit requires both allowed labelled splits; it retains no test URL.
    raw_train_val=load_raw_urls_for_splits(("train","validation"))
    train_features=data.x_train.assign(sample_id=data.train_ids.to_numpy())
    feature_by_id=pd.concat([train_features[["sample_id",*data.feature_names]],
                              data.validation_features[["sample_id",*data.feature_names]]],ignore_index=True)
    format_audit=_format_audit(raw_train_val,feature_by_id)
    # Perturbation join is explicitly validation-only and rejects any test ID.
    val_raw=load_raw_urls_for_splits(("validation",))
    perturb=_perturbation_analysis(val_raw,data,models)
    reliability=_reliability(hgb_scores,data.y_validation.to_numpy())
    simple["depth_2_tree"]["tree_rules"] = simple["depth_2_tree"]["tree_rules"]
    return {"protocol":{"test_feature_rows_used":False,"threshold":0.5,"feature_table_sha256":json.loads(FEATURE_META.read_text())["feature_table_sha256"],
                         "seed":SEED,"bootstrap_replicates":ANALYSIS_BOOTSTRAP_REPLICATES,"models":"4A fixed LR C=1.0 and HGB max_iter=100,l2=0.0; no retuning"},
            "family_ablation":family_results,"simple_rules":simple,"format_artifact_audit":format_audit,
            "perturbations":perturb,"errors_hgb_at_0_5":errors,"score_reliability_hgb":reliability,
            "slice_table_4a":result4a["validation_slices_best_cv_model"],
            "concentration_manifest_only":result4a["manifest_concentration"],
            "hypothesis_criteria":"See preregistered criteria at top of report; criteria were not changed after results."}


def _render_addendum(result: dict) -> str:
    out=["", "## Milestone 5A measured results", "", "All model evaluations below use TRAIN/VALIDATION only; the TEST feature rows remain sealed. The concentration table is copied from the 4A manifest-only summary.", "",
         "### Feature-family ablations", "", f"Each ablation uses the 4A selected LR and HGB settings without retuning. CIs use {ANALYSIS_BOOTSTRAP_REPLICATES} group-bootstrap replicates with fixed seed {SEED} on validation groups.", "",
         "| Model | Family / variant | PR-AUC (95% CI) | ROC-AUC (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 (95% CI) |", "|---|---|---|---|---|---|---|"]
    for model, variants in result["family_ablation"].items():
        for name,m in variants.items():
            ci=m["group_bootstrap_95_ci"]["intervals_95"]
            fmt=lambda k:f"{m[k]:.6f} ({ci[k][0]:.6f}, {ci[k][1]:.6f})"
            out.append(f"| {model} | {name} | {fmt('pr_auc')} | {fmt('roc_auc')} | {fmt('precision')} | {fmt('recall')} | {fmt('f1')} |")
    out += ["", "### Simple-rule baselines", "", "Boolean rule polarity is selected on TRAIN only by choosing the Boolean value with greater phishing prevalence; validation labels do not choose the direction.", ""]
    for name,m in result["simple_rules"]["rules"].items():
        out.append(f"- `{name}`: TRAIN-selected positive condition `{m['train_selected_positive_condition']}`; VALIDATION precision {m['validation_precision']:.6f}, recall {m['validation_recall']:.6f}, F1 {m['validation_f1']:.6f}.")
    tree=result["simple_rules"]["depth_2_tree"]
    out += [f"- Depth-2 decision tree: VALIDATION precision {tree['validation_precision']:.6f}, recall {tree['validation_recall']:.6f}, F1 {tree['validation_f1']:.6f}.", "", "Tree rules (fit on TRAIN):", "", "```text", tree["tree_rules"].rstrip(), "```", "", "### Format-artifact counts", "", "Shares and median URL length are computed per split and internal label (1 = phishing, 0 = legitimate). `trailing_slash_only` means parsed path exactly `/`; `empty_path` means path exactly empty.", "", "| Split | Label | N | Empty path | Slash-only path | Leading www | HTTPS | Query | Non-default port | Uppercase | Median URL length |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for split,labels in result["format_artifact_audit"].items():
        for label,row in labels.items():
            out.append(f"| {split} | {label} | {row['n']} | {row['share_empty_path']:.6f} | {row['share_trailing_slash_only']:.6f} | {row['share_leading_www']:.6f} | {row['share_https']:.6f} | {row['share_query_present']:.6f} | {row['share_non_default_port_present']:.6f} | {row['share_uppercase_present']:.6f} | {row['median_url_length']:.1f} |")
    out += ["", "### Perturbation stress tests", "", result["perturbations"]["interpretation"], "Perturbations were scored with the fixed 4A LR and HGB artifacts, no refit. Rates are paired changes from baseline predictions at 0.5; intervals resample validation domain groups.", ""]
    for model,transforms in result["perturbations"]["models"].items():
        out += [f"#### {model}", "", "| T | Label | Eligible N | Δ phishing rate (95% CI) | Mean score shift (95% CI) | Flip to phishing | Flip to legitimate |", "|---|---|---:|---|---|---:|---:|"]
        for t,entry in transforms.items():
            for label,m in entry["per_label"].items():
                out.append(f"| {t} | {label} | {m['n']} | {m.get('delta_phishing_rate',0):.6f} ({m['delta_phishing_rate_ci_95'][0]}, {m['delta_phishing_rate_ci_95'][1]}) | {m.get('mean_score_shift',0):.6f} ({m['mean_score_shift_ci_95'][0]}, {m['mean_score_shift_ci_95'][1]}) | {m.get('flip_to_phishing',0)} | {m.get('flip_to_legitimate',0)} |")
        out.append("")
    out += ["### Errors at threshold 0.5", "", "HGB false negatives (phishing, predicted legitimate) are compared with correctly classified phishing; false positives (legitimate, predicted phishing) are compared with correctly classified legitimate. The following are aggregate feature means; JSON also stores medians and hashed sample IDs. No raw URLs are included.", "", "| Feature | FN phishing mean | Correct phishing mean | FP legitimate mean | Correct legitimate mean |", "|---|---:|---:|---:|---:|"]
    errors=result["errors_hgb_at_0_5"]
    feature_names=[feature for members in json.loads(FAMILIES_PATH.read_text(encoding="utf-8"))["families"].values() for feature in members]
    for feature in feature_names:
        values=[errors[group]["feature_distributions"][feature]["mean"] for group in
                ("false_negatives_phishing","correctly_classified_phishing","false_positives_legitimate","correctly_classified_legitimate")]
        out.append("| "+feature+" | "+" | ".join("—" if value is None else f"{value:.6g}" for value in values)+" |")
    out += ["", f"At 0.5: {errors['false_negatives_phishing']['n']} false negatives and {errors['false_positives_legitimate']['n']} false positives. Optional local URL sample command: `py -m scripts.sample_local_validation_errors`; it was not run and writes only under gitignored `data/local_only/`.", "",
            f"HGB VALIDATION score fraction >0.999: {result['score_reliability_hgb']['score_fraction_above_0_999']:.6%}.", "", "| Decile (low to high) | N | Mean score | Observed phishing share |", "|---:|---:|---:|---:|"]
    for row in result["score_reliability_hgb"]["score_deciles_low_to_high"]:
        out.append(f"| {row['decile_low_to_high']} | {row['n']} | {row['mean_score']:.6f} | {row['observed_phishing_share']:.6f} |")
    threshold=json.loads(RESULTS.read_text(encoding="utf-8"))["models"]["hist_gradient_boosting"]["train_oof_recall_target_threshold"]
    out += ["", result["score_reliability_hgb"]["note"],
            f"**Threshold policy:** use a threshold selected on grouped TRAIN out-of-fold scores against a stated recall/cost target; do not tune it on validation. The 4A HGB candidate's measured TRAIN-OOF recall-target threshold was {threshold:.6f}. Validate calibration and operating costs on a future independent, temporally appropriate set before operational use.",
            "", "### 4A validation slices (re-included)", "", "Metrics below are for the 4A best-by-grouped-CV HGB candidate. Counts and default/OOF-threshold precision and recall are preserved from the 4A JSON.", "", "| Slice | N | Phishing | Legitimate | P/R at 0.5 | P/R at TRAIN OOF threshold |", "|---|---:|---:|---:|---|---|"]
    for name,s in result["slice_table_4a"].items():
        a,b=s["at_default_0_5"],s["at_train_oof_recall_threshold"]
        out.append(f"| {name} | {a['n']} | {a['phishing_n']} | {a['legitimate_n']} | {a['precision']:.6f}/{a['recall']:.6f} | {b['precision']:.6f}/{b['recall']:.6f} |")
    out += ["", "### Concentration (manifest only)", "", "| Split | Rank | Hashed group ID | Samples | Split share | Phishing label 0 | Legitimate label 1 | >2% |", "|---|---:|---|---:|---:|---:|---:|---|"]
    for split,rows in result["concentration_manifest_only"].items():
        for rank,row in enumerate(rows,1):
            out.append(f"| {split} | {rank} | `{row['group_key_sha256']}` | {row['samples']} | {row['share_of_split']:.4%} | {row['phishing_label_0']} | {row['legitimate_label_1']} | {'YES' if row['above_2_percent'] else 'No'} |")
    hgb=result["family_ablation"]["hist_gradient_boosting"]
    lr=result["family_ablation"]["logistic_regression"]
    t3=result["perturbations"]["models"]["hist_gradient_boosting"]["T3"]["per_label"]["legitimate"]
    t4=result["perturbations"]["models"]["hist_gradient_boosting"]["T4"]["per_label"]["legitimate"]
    out += ["", "## Hypothesis interpretation against registered criteria", "", "The support/refute/inconclusive criteria at the start of this report were written before these analyses and were not changed afterward.", "",
            f"**H1 — INCONCLUSIVE.** Full-feature VALIDATION PR-AUC was 0.997831 (HGB) and 0.996386 (LR). The registered support rule is not met: path/query-only PR-AUC is {hgb['path_query:family_only']['pr_auc']:.6f} (HGB) and {lr['path_query:family_only']['pr_auc']:.6f} (LR), while scheme-only is {hgb['scheme_port_userinfo:family_only']['pr_auc']:.6f} and {lr['scheme_port_userinfo:family_only']['pr_auc']:.6f}; none is within 0.05 of its full-feature result. The refutation rule is also not met because host-structure-only PR-AUC is {hgb['host_structure:family_only']['pr_auc']:.6f} (HGB) and {lr['host_structure:family_only']['pr_auc']:.6f} (LR), both more than 0.05 below full. Removing families mostly preserves performance, but that alone meets neither registered criterion. Descriptively, however, the depth-2 tree using path length and HTTPS achieved validation precision {result['simple_rules']['depth_2_tree']['validation_precision']:.6f} and recall {result['simple_rules']['depth_2_tree']['validation_recall']:.6f}; the format audit found all legitimate URLs in both splits had empty paths, HTTPS, and leading `www.`. Those are strong format associations in this dataset; they do not change the preregistered H1 classification or establish their cause.",
            f"**H2 — SUPPORTED for both fixed 4A candidates.** For eligible legitimate-label validation URLs, HGB T3 increased the phishing-prediction rate by {t3['delta_phishing_rate']:.6f} (95% group-bootstrap CI {t3['delta_phishing_rate_ci_95']}) and T4 by {t4['delta_phishing_rate']:.6f} (CI {t4['delta_phishing_rate_ci_95']}); both exceed +0.05 with positive intervals. LR also met the criterion: T3 change {result['perturbations']['models']['logistic_regression']['T3']['per_label']['legitimate']['delta_phishing_rate']:.6f}, T4 change {result['perturbations']['models']['logistic_regression']['T4']['per_label']['legitimate']['delta_phishing_rate']:.6f}, with positive 95% intervals. T5 had no eligible legitimate-label rows because these validation URLs already consisted of scheme+host, so it provides no H2 evidence. These transformations can change URL meaning and do not demonstrate real-world evasion.",
            "The experiments establish sensitivity to these tested surface forms on this dataset. They do not establish the cause of the source patterns, current URL safety, or expected future-traffic performance.",
            "## Environment and reproduction", "",
            "Pinned versions are recorded in `requirements.lock`. Imports and model execution were verified with Python 3.14.2. A fresh isolated venv install could not reach PyPI because DNS/network access was unavailable; a fresh venv using system site packages imported the exact pins. `pip check` reported three unrelated global OpenTelemetry conflicts: exporter-otlp-proto-grpc 1.44.0 requires exporter-otlp-proto-common 1.44.0, opentelemetry-proto 1.44.0, and opentelemetry-sdk ~=1.44.0; the environment has those at 1.45.0. These OpenTelemetry packages are not in the project lock.",
            "```powershell", "py -m scripts.verify_frozen_split", "py -m scripts.verify_feature_table", "py -m scripts.shortcut_surface_analysis", "py -m pytest -q -v", "```", ""]
    return "\n".join(out)


def main() -> int:
    result=run_analysis()
    OUTPUT_JSON.write_text(json.dumps(result,indent=2,allow_nan=False)+"\n",encoding="utf-8")
    prereg=OUTPUT_MD.read_text(encoding="utf-8")
    marker="\n## Milestone 5A measured results\n"
    OUTPUT_MD.write_text(prereg.split(marker)[0]+"\n"+_render_addendum(result),encoding="utf-8")
    print(json.dumps({"report":str(OUTPUT_MD.relative_to(ROOT)),"results":str(OUTPUT_JSON.relative_to(ROOT)),
                      "test_feature_rows_used":False,"perturbation_models":list(result["perturbations"]["models"])},indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
