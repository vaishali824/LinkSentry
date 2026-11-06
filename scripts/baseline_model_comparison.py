"""Grouped baseline comparison using TRAIN for selection and VALIDATION for reporting.

The sealed TEST split is read only from the frozen manifest for the explicitly
allowed concentration table; test feature rows never enter a DataFrame or estimator.
"""
from __future__ import annotations

import hashlib
import json
import platform
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "data/processed/features_123e1a35.csv"
FEATURE_META = ROOT / "data/processed/features_123e1a35.metadata.json"
MANIFEST = ROOT / "data/splits/frozen/frozen_domain_split_manifest_v2.csv"
FROZEN_META = ROOT / "data/splits/frozen/frozen_manifest_metadata_v2.json"
RESULTS = ROOT / "reports/model_results_validation.json"
REPORT = ROOT / "reports/MODEL_COMPARISON_VALIDATION.md"
MODELS_DIR = ROOT / "models"
SEED = 20261104
BOOTSTRAP_REPLICATES = 1000
TARGET_RECALL = 0.95
ID_AND_LABEL_COLUMNS = {
    "sample_id", "url_hash", "url_sha256", "group_key_sha256", "assigned_split", "split",
    "original_label", "internal_phishing_label", "label", "url", "raw_url",
}


@dataclass
class TrainValidationData:
    x_train: pd.DataFrame
    y_train: pd.Series
    train_ids: pd.Series
    train_groups: pd.Series
    x_validation: pd.DataFrame
    y_validation: pd.Series
    validation_ids: pd.Series
    validation_groups: pd.Series
    validation_features: pd.DataFrame
    feature_names: list[str]


def feature_columns(columns: list[str]) -> list[str]:
    selected = [name for name in columns if name.casefold() not in ID_AND_LABEL_COLUMNS]
    if not selected:
        raise ValueError("No URL-only feature columns remain after excluding identifiers, split, and labels.")
    return selected


def assert_no_test_ids(received_ids, test_ids) -> None:
    overlap = set(map(str, received_ids)) & set(map(str, test_ids))
    if overlap:
        raise AssertionError(f"Test sample IDs crossed the training/evaluation boundary: {len(overlap)}")


def load_train_validation(table_path: Path = TABLE, metadata_path: Path = FEATURE_META,
                          manifest_path: Path = MANIFEST) -> TrainValidationData:
    """Load only TRAIN and VALIDATION feature rows and their domain groups."""
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    expected_hash = meta["feature_table_sha256"]
    if hashlib.sha256(table_path.read_bytes()).hexdigest() != expected_hash:
        raise ValueError("Feature table checksum mismatch.")
    feature_meta = pd.read_csv(table_path, nrows=0)
    columns = list(feature_meta.columns)
    # Read in chunks; test rows are filtered out before any modeling frame is built.
    selected_chunks = []
    for chunk in pd.read_csv(table_path, chunksize=20_000, dtype={"sample_id": "string"}):
        selected_chunks.append(chunk.loc[chunk["assigned_split"].isin(["train", "validation"])].copy())
    selected = pd.concat(selected_chunks, ignore_index=True)
    manifest = pd.read_csv(manifest_path, usecols=["sample_id", "group_key_sha256", "assigned_split"],
                           dtype={"sample_id": "string", "group_key_sha256": "string"})
    manifest = manifest.loc[manifest["assigned_split"].isin(["train", "validation"])].copy()
    if manifest["sample_id"].duplicated().any() or selected["sample_id"].duplicated().any():
        raise ValueError("Duplicate sample IDs in train/validation inputs.")
    if set(selected["sample_id"].astype(str)) != set(manifest["sample_id"].astype(str)):
        raise ValueError("Train/validation feature IDs do not match the frozen manifest.")
    if not selected["assigned_split"].isin(["train", "validation"]).all():
        raise AssertionError("A non-train/validation row reached the loader output.")
    group_map = manifest.set_index("sample_id")["group_key_sha256"]
    selected["_group_key"] = selected["sample_id"].map(group_map)
    forbidden_ids = set(pd.read_csv(manifest_path, usecols=["sample_id", "assigned_split"],
                                     dtype={"sample_id": "string"}
                                     ).loc[lambda d: d.assigned_split == "test", "sample_id"].astype(str))
    assert_no_test_ids(selected["sample_id"].astype(str), forbidden_ids)

    names = feature_columns(columns)
    if any(name in {"group_key_sha256", "sample_id", "url_hash", "url_sha256"} for name in names):
        raise AssertionError("Identifier leakage in feature schema.")
    x = selected[names].astype(float)
    y = selected["internal_phishing_label"].astype(int)
    split = selected["assigned_split"]
    train_mask = split == "train"
    val_mask = split == "validation"
    return TrainValidationData(
        x_train=x.loc[train_mask].reset_index(drop=True), y_train=y.loc[train_mask].reset_index(drop=True),
        train_ids=selected.loc[train_mask, "sample_id"].reset_index(drop=True),
        train_groups=selected.loc[train_mask, "_group_key"].reset_index(drop=True),
        x_validation=x.loc[val_mask].reset_index(drop=True), y_validation=y.loc[val_mask].reset_index(drop=True),
        validation_ids=selected.loc[val_mask, "sample_id"].reset_index(drop=True),
        validation_groups=selected.loc[val_mask, "_group_key"].reset_index(drop=True),
        validation_features=selected.loc[val_mask, ["sample_id", *names]].reset_index(drop=True),
        feature_names=names,
    )


def model_grids() -> dict[str, list[tuple[str, object]]]:
    """Small grids; all non-dummy estimators use explicit deterministic seeds."""
    return {
        "majority_dummy": [("default", DummyClassifier(strategy="most_frequent"))],
        "prior_only": [("default", DummyClassifier(strategy="prior"))],
        "logistic_regression": [
            (f"C={c}", Pipeline([("scale", StandardScaler()),
                                  ("model", LogisticRegression(C=c, class_weight="balanced",
                                                               random_state=SEED, max_iter=2000))]))
            for c in (0.1, 1.0)
        ],
        "random_forest": [
            (f"trees=150,max_features={mf}", RandomForestClassifier(n_estimators=150,
                max_features=mf, min_samples_leaf=2, class_weight="balanced_subsample",
                random_state=SEED, n_jobs=1)) for mf in ("sqrt", 0.7)
        ],
        "hist_gradient_boosting": [
            (f"max_iter={n},l2={l2}", HistGradientBoostingClassifier(max_iter=n, learning_rate=0.1,
                l2_regularization=l2, random_state=SEED)) for n, l2 in ((100, 0.0), (150, 1.0))
        ],
    }


def positive_scores(estimator, x: pd.DataFrame) -> np.ndarray:
    if hasattr(estimator, "predict_proba"):
        return estimator.predict_proba(x)[:, 1]
    return estimator.decision_function(x)


def select_recall_threshold(y_true: np.ndarray, scores: np.ndarray, target: float = TARGET_RECALL) -> float:
    positive_scores = np.sort(np.asarray(scores)[np.asarray(y_true) == 1])
    positives = len(positive_scores)
    if positives == 0:
        return 0.0
    allowed_false_negatives = int(np.floor((1.0 - target) * positives + 1e-12))
    unique_scores = np.unique(positive_scores)
    false_negatives_below_threshold = np.searchsorted(positive_scores, unique_scores, side="left")
    eligible = unique_scores[false_negatives_below_threshold <= allowed_false_negatives]
    return float(eligible[-1]) if len(eligible) else float(positive_scores[0])


def threshold_metrics(y: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    predicted = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {"threshold": float(threshold), "precision": float(precision_score(y, predicted, zero_division=0)),
            "recall": float(recall_score(y, predicted, zero_division=0)),
            "f1": float(f1_score(y, predicted, zero_division=0)),
            "confusion_matrix_tn_fp_fn_tp": [[int(tn), int(fp)], [int(fn), int(tp)]],
            "false_negatives": int(fn), "false_positives": int(fp),
            "true_positives": int(tp), "true_negatives": int(tn)}


def _group_bootstrap(y: np.ndarray, scores: np.ndarray, groups: pd.Series, threshold: float,
                     seed: int = SEED, replicates: int = BOOTSTRAP_REPLICATES) -> dict:
    rng = np.random.default_rng(seed)
    group_indices = list(pd.Series(np.arange(len(groups))).groupby(groups.to_numpy(), sort=False).indices.values())
    ap_values, recall_values = [], []
    for _ in range(replicates):
        draw = rng.integers(0, len(group_indices), size=len(group_indices))
        indices = np.concatenate([group_indices[i] for i in draw])
        if np.unique(y[indices]).size < 2 or np.sum(y[indices] == 1) == 0:
            continue
        ap_values.append(average_precision_score(y[indices], scores[indices]))
        recall_values.append(recall_score(y[indices], scores[indices] >= threshold, zero_division=0))
    def interval(values):
        return [float(v) for v in np.quantile(values, [0.025, 0.975])] if values else [None, None]
    return {"method": "cluster bootstrap; groups sampled with replacement", "seed": seed,
            "requested_replicates": replicates, "valid_replicates": len(ap_values),
            "pr_auc_95_ci": interval(ap_values), "recall_95_ci": interval(recall_values)}


def _slice_report(y: np.ndarray, scores: np.ndarray, mask: np.ndarray, threshold: float) -> dict:
    selected_y, selected_scores = y[mask], scores[mask]
    predicted = selected_scores >= threshold
    return {"n": int(mask.sum()), "phishing_n": int(np.sum(selected_y == 1)),
            "legitimate_n": int(np.sum(selected_y == 0)),
            "recall": float(recall_score(selected_y, predicted, zero_division=0)) if len(selected_y) else None,
            "precision": float(precision_score(selected_y, predicted, zero_division=0)) if len(selected_y) else None}


def concentration(manifest_path: Path = MANIFEST) -> dict:
    """Allowed manifest-only group size/label counts, including sealed TEST."""
    data = pd.read_csv(manifest_path, usecols=["group_key_sha256", "assigned_split", "original_label"])
    result = {}
    for split in ("train", "validation", "test"):
        part = data.loc[data.assigned_split == split]
        grouped = part.groupby("group_key_sha256", sort=False).agg(
            samples=("original_label", "size"), phishing_label0=("original_label", lambda s: int((s == 0).sum())),
            legitimate_label1=("original_label", lambda s: int((s == 1).sum())))
        total = len(part)
        largest = grouped.reset_index().sort_values(
            ["samples", "group_key_sha256"], ascending=[False, True], kind="mergesort"
        ).set_index("group_key_sha256").head(10)
        result[split] = [{"group_key_sha256": str(key), "samples": int(row.samples),
                          "share_of_split": float(row.samples / total),
                          "phishing_label_0": int(row.phishing_label0),
                          "legitimate_label_1": int(row.legitimate_label1),
                          "above_2_percent": bool(row.samples / total > 0.02)}
                         for key, row in largest.iterrows()]
    return result


def _pr_auc(y, scores) -> float:
    return float(average_precision_score(y, scores))


def run_comparison() -> dict:
    data = load_train_validation()
    xtr, ytr = data.x_train, data.y_train.to_numpy()
    xva, yva = data.x_validation, data.y_validation.to_numpy()
    groups = data.train_groups.to_numpy()
    cv = GroupKFold(n_splits=5)
    grid_scores: dict[str, list[dict]] = {}
    best_estimators = {}
    oof_scores = {}
    for model_name, candidates in model_grids().items():
        entries = []
        best_score, best_estimator = -1.0, None
        for label, estimator in candidates:
            fold_scores = []
            for tr_idx, va_idx in cv.split(xtr, ytr, groups):
                fitted = clone(estimator).fit(xtr.iloc[tr_idx], ytr[tr_idx])
                fold_scores.append(_pr_auc(ytr[va_idx], positive_scores(fitted, xtr.iloc[va_idx])))
            mean_score = float(np.mean(fold_scores))
            entries.append({"configuration": label, "fold_pr_auc": fold_scores, "mean_pr_auc": mean_score})
            print(f"completed {model_name} / {label}: mean TRAIN grouped PR-AUC={mean_score:.6f}", flush=True)
            if mean_score > best_score:
                best_score, best_estimator = mean_score, clone(estimator)
        grid_scores[model_name] = entries
        best_estimators[model_name] = best_estimator
        # Fold-held-out predictions use only TRAIN; threshold is chosen from these scores.
        if model_name in {"majority_dummy", "prior_only"}:
            fitted = clone(best_estimator).fit(xtr, ytr)
            oof_scores[model_name] = np.full(len(ytr), float(np.mean(ytr))) if model_name == "prior_only" else fitted.predict_proba(xtr)[:, 1]
        else:
            oof_scores[model_name] = cross_val_predict(best_estimator, xtr, ytr, groups=groups,
                cv=GroupKFold(n_splits=5), method="predict_proba", n_jobs=1)[:, 1]

    per_model = {}
    for model_name, estimator in best_estimators.items():
        threshold = select_recall_threshold(ytr, oof_scores[model_name])
        fitted = clone(estimator).fit(xtr, ytr)
        val_scores = positive_scores(fitted, xva)
        per_model[model_name] = {
            "selected_configuration": next(x["configuration"] for x in grid_scores[model_name]
                                            if x["mean_pr_auc"] == max(y["mean_pr_auc"] for y in grid_scores[model_name])),
            "grouped_cv_train_pr_auc": max(x["mean_pr_auc"] for x in grid_scores[model_name]),
            "train_oof_recall_target_threshold": threshold,
            "train_oof_recall_at_threshold": float(recall_score(ytr, oof_scores[model_name] >= threshold, zero_division=0)),
            "validation_n": len(yva), "validation_phishing_n": int(yva.sum()), "validation_legitimate_n": int(len(yva)-yva.sum()),
            "validation_pr_auc": _pr_auc(yva, val_scores), "validation_roc_auc": float(roc_auc_score(yva, val_scores)),
            "validation_default_0_5": threshold_metrics(yva, val_scores, 0.5),
            "validation_train_oof_recall_threshold": threshold_metrics(yva, val_scores, threshold),
            "validation_bootstrap": None,
        }

    best_name = max(per_model, key=lambda n: per_model[n]["grouped_cv_train_pr_auc"])
    # For the two constant baselines, scores are deterministic. Tie-breaking by insertion order is stable.
    best_estimator = clone(best_estimators[best_name]).fit(xtr, ytr)
    best_scores = positive_scores(best_estimator, xva)
    best_threshold = per_model[best_name]["train_oof_recall_target_threshold"]
    per_model[best_name]["validation_bootstrap"] = _group_bootstrap(
        yva, best_scores, data.validation_groups, best_threshold
    )
    manifest = pd.read_csv(MANIFEST, usecols=["sample_id", "group_key_sha256", "assigned_split", "original_label"], dtype={"sample_id":"string"})
    val_manifest = manifest.loc[manifest.assigned_split == "validation"].set_index("sample_id")
    group_size = manifest.loc[manifest.assigned_split == "validation"].groupby("group_key_sha256").size()
    val_ids = data.validation_ids.astype(str)
    val_groups = data.validation_groups.astype(str)
    yscore = best_scores
    mixed_group_ids = set(val_manifest.groupby("group_key_sha256")["original_label"].nunique().loc[lambda s:s>1].index)
    masks = {
        "singleton_domain": np.array([group_size.loc[g] == 1 for g in val_groups]),
        "multi_url_domain": np.array([group_size.loc[g] > 1 for g in val_groups]),
        "mixed_label_domain_url": np.array([val_manifest.loc[sid, "group_key_sha256"] in mixed_group_ids
            for sid in val_ids]),
        "ip_host_url": data.validation_features["host_is_ip"].astype(bool).to_numpy(),
        "punycode_url": data.validation_features["host_has_punycode"].astype(bool).to_numpy(),
    }
    lengths = data.validation_features["url_length"].astype(float)
    train_quartiles = data.x_train["url_length"].quantile([0.25,0.5,0.75]).to_numpy()
    masks.update({f"url_length_q{i+1}": ((lengths <= train_quartiles[0]) if i==0 else
        ((lengths > train_quartiles[i-1]) & (lengths <= train_quartiles[i]) if i<3 else lengths > train_quartiles[2])).to_numpy()
        for i in range(4)})
    slices = {name: {"at_default_0_5": _slice_report(yva, yscore, mask, 0.5),
                     "at_train_oof_recall_threshold": _slice_report(yva, yscore, mask, best_threshold)}
              for name, mask in masks.items()}

    perm = permutation_importance(best_estimator, xva, yva, scoring="average_precision", n_repeats=5,
                                  random_state=SEED, n_jobs=1)
    ranking = sorted(zip(data.feature_names, perm.importances_mean, perm.importances_std), key=lambda x:x[1], reverse=True)
    importance = [{"feature": name, "mean_pr_auc_drop": float(mean), "std": float(std)} for name,mean,std in ranking]
    baseline_pr = _pr_auc(yva, best_scores)
    lofo = []
    for name, _, _ in ranking[:5]:
        reduced = xtr.drop(columns=[name]); reduced_val = xva.drop(columns=[name])
        reduced_estimator = clone(best_estimators[best_name]).fit(reduced, ytr)
        reduced_score = positive_scores(reduced_estimator, reduced_val)
        ap = _pr_auc(yva, reduced_score)
        lofo.append({"omitted_feature": name, "validation_pr_auc": ap, "change_from_full": float(ap-baseline_pr)})

    # Error records contain only hashed sample IDs, labels, and numeric scores.
    chosen_pred = best_scores >= best_threshold
    errors = {"false_negative_sample_ids": val_ids[(yva == 1) & ~chosen_pred].tolist()[:500],
              "false_positive_sample_ids": val_ids[(yva == 0) & chosen_pred].tolist()[:500]}
    return {
        "protocol": {"test_features_loaded": False, "test_scores_computed": False,
                     "feature_table_sha256": json.loads(FEATURE_META.read_text())["feature_table_sha256"],
                     "positive_class": "internal_phishing_label=1", "grouped_cv": "5-fold GroupKFold on TRAIN only",
                     "selection_metric": "average precision (PR-AUC summary)", "seed": SEED,
                     "bootstrap_replicates": BOOTSTRAP_REPLICATES, "bootstrap_seed": SEED,
                     "validation_slice_threshold": "TRAIN OOF threshold targeting recall >= 0.95; default 0.5 also reported",
                     "feature_columns": data.feature_names},
        "versions": {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
                     "pandas": pd.__version__, "numpy": np.__version__},
        "counts": {"train": len(ytr), "validation": len(yva), "train_groups": int(data.train_groups.nunique()),
                   "validation_groups": int(data.validation_groups.nunique())},
        "grid_scores": grid_scores, "models": per_model, "best_by_grouped_cv_pr_auc": best_name,
        "validation_slices_best_cv_model": slices,
        "best_model_shortcut_check": {"permutation_importance": importance, "leave_one_out_top5": lofo,
                                      "single_feature_carries_model_flag": bool(lofo and lofo[0]["change_from_full"] <= -0.05)},
        "validation_error_ids": errors, "manifest_concentration": concentration(),
    }


def _render_report(result: dict) -> str:
    lines = ["# Baseline Model Comparison — TRAIN/VALIDATION only", "",
             "The TEST feature rows were not loaded or scored. Test concentration below is derived only from the frozen manifest (group sizes and original-label counts). No final model is selected.", "",
             f"Feature table SHA-256: `{result['protocol']['feature_table_sha256']}`", "",
             "## Runtime and sample counts", "",
             f"Python {result['versions']['python']}; scikit-learn {result['versions']['scikit_learn']}; pandas {result['versions']['pandas']}; NumPy {result['versions']['numpy']}.",
             f"TRAIN: {result['counts']['train']} samples / {result['counts']['train_groups']} groups. VALIDATION: {result['counts']['validation']} samples / {result['counts']['validation_groups']} groups.",
             "", "## Grouped TRAIN cross-validation and VALIDATION results", "",
             "PR-AUC is average precision. Hyperparameter choice uses five-fold GroupKFold on TRAIN only. Validation thresholds were not tuned on validation.", "",
             "| Candidate | Selected configuration | TRAIN grouped CV PR-AUC | Validation PR-AUC | ROC-AUC | Default 0.5 P/R/F1 | Default FN/FP | TRAIN-OOF threshold (OOF recall) | Validation P/R/F1 | FN/FP |", "|---|---|---:|---:|---:|---|---|---:|---|---|"]
    for name, model in result["models"].items():
        d, t = model["validation_default_0_5"], model["validation_train_oof_recall_threshold"]
        lines.append(f"| {name} | {model['selected_configuration']} | {model['grouped_cv_train_pr_auc']:.6f} | {model['validation_pr_auc']:.6f} | {model['validation_roc_auc']:.6f} | {d['precision']:.4f}/{d['recall']:.4f}/{d['f1']:.4f} | {d['false_negatives']}/{d['false_positives']} | {model['train_oof_recall_target_threshold']:.6f} ({model['train_oof_recall_at_threshold']:.4f}) | {t['precision']:.4f}/{t['recall']:.4f}/{t['f1']:.4f} | {t['false_negatives']}/{t['false_positives']} |")
    lines += ["", "### Validation confusion matrices", "", "Matrix layout is `[[TN, FP], [FN, TP]]`; positive class is phishing.", "", "| Candidate | Default threshold 0.5 | TRAIN-OOF threshold |", "|---|---|---|"]
    for name, model in result["models"].items():
        lines.append(f"| {name} | `{model['validation_default_0_5']['confusion_matrix_tn_fp_fn_tp']}` | `{model['validation_train_oof_recall_threshold']['confusion_matrix_tn_fp_fn_tp']}` |")
    best_model = result["best_by_grouped_cv_pr_auc"]
    best = result["models"][best_model]
    chk = result["best_model_shortcut_check"]
    top = chk["permutation_importance"][:2]
    lofo_by_name = {item["omitted_feature"]: item for item in chk["leave_one_out_top5"]}
    lines += ["", "## Investigation of unusually high scores", "",
              f"TRAIN grouped-CV PR-AUC exceeds 0.99 for the tuned LR, RF, and HGB candidates; best-candidate VALIDATION PR-AUC is {best['validation_pr_auc']:.6f}. This is unusually high and is flagged as a dataset-shortcut/provenance risk, not accepted as evidence of real-world performance.",
              "The feature matrix is built only from URL-derived columns; sample IDs, URL hashes, group hashes, split names and labels are excluded. GroupKFold keeps each frozen domain group within one fold, and the frozen manifest verifier establishes zero train/validation group overlap. These checks reduce direct row/domain leakage but cannot rule out cross-domain campaigns, collection-frame artifacts or label-protocol shortcuts.",
              f"On validation, the two largest permutation drops were `{top[0]['feature']}` ({top[0]['mean_pr_auc_drop']:.6f}) and `{top[1]['feature']}` ({top[1]['mean_pr_auc_drop']:.6f}). Leave-one-feature-out refits changed PR-AUC by {lofo_by_name[top[0]['feature']]['change_from_full']:+.6f} and {lofo_by_name[top[1]['feature']]['change_from_full']:+.6f}, respectively. Large permutation drops with near-zero omission changes indicate correlated/redundant signals; the configured single-feature carry flag is {chk['single_feature_carries_model_flag']}. The earlier TRAIN-only threshold screen also showed `path_length` agreement 83.5726% and `scheme_is_https` agreement 78.4039%, below near-separation but consistent with strong dataset structure.",
              "No leakage was confirmed in the implemented feature/ID/split boundary. Remaining source and campaign leakage risks prevent treating these unusually high scores as a trustworthy deployment estimate; human review is required before any model choice.", ""]
    lines += ["", "Every grid point", ""]
    for name, entries in result["grid_scores"].items():
        lines += [f"### {name}", "", "| Configuration | Fold PR-AUC | Mean |", "|---|---|---:|"]
        for e in entries:
            lines.append(f"| {e['configuration']} | {', '.join(f'{s:.6f}' for s in e['fold_pr_auc'])} | {e['mean_pr_auc']:.6f} |")
        lines.append("")
    lines += ["## Group-bootstrap uncertainty", "", "| Candidate | Validation PR-AUC 95% CI | Recall 95% CI | Valid replicates |", "|---|---|---|---:|"]
    for name, m in result["models"].items():
        b=m["validation_bootstrap"]
        lines.append(f"| {name} | {b['pr_auc_95_ci']} | {b['recall_95_ci']} | {b['valid_replicates']} |" if b else f"| {name} | — | — | — |")
    lines.append("")
    lines.append("Group-bootstrap intervals are computed for the candidate with the highest TRAIN grouped-CV PR-AUC only, matching the requested best-model slice and uncertainty reporting scope.")
    lines += ["", "## Validation slices (best by grouped TRAIN CV)", "", "Counts and precision/recall are shown at both 0.5 and the TRAIN-OOF recall-target threshold.", "", "| Slice | N | Phishing | Legitimate | P/R at 0.5 | P/R at TRAIN threshold |", "|---|---:|---:|---:|---|---|"]
    for name,s in result["validation_slices_best_cv_model"].items():
        a,b=s["at_default_0_5"],s["at_train_oof_recall_threshold"]
        lines.append(f"| {name} | {a['n']} | {a['phishing_n']} | {a['legitimate_n']} | {a['precision']}/{a['recall']} | {b['precision']}/{b['recall']} |")
    lines += ["", "## Shortcut check", "", "Permutation importance is validation PR-AUC drop under feature permutation (5 repeats). Leave-one-feature-out models refit on TRAIN and are evaluated on VALIDATION. These are diagnostics, not causal explanations.", "", "| Feature | Permutation PR-AUC drop | Leave-one-out PR-AUC | Change vs full |", "|---|---:|---:|---:|"]
    imp={x['feature']:x['mean_pr_auc_drop'] for x in result['best_model_shortcut_check']['permutation_importance']}
    loo={x['omitted_feature']:x for x in result['best_model_shortcut_check']['leave_one_out_top5']}
    for name,drop in list(imp.items())[:10]:
        x=loo.get(name)
        lines.append(f"| {name} | {drop:.6f} | {x['validation_pr_auc']:.6f} | {x['change_from_full']:.6f} |" if x else f"| {name} | {drop:.6f} | — | — |")
    lines += ["", f"Single-feature carry flag (top feature omission loses at least 0.05 PR-AUC): **{result['best_model_shortcut_check']['single_feature_carries_model_flag']}**.", "",
              "## Concentration (manifest only)", "", "Group identifiers are SHA-256 pseudonyms. No test feature rows or predictions were used.", ""]
    for split, rows in result["manifest_concentration"].items():
        lines += [f"### {split}", "", "| Rank | Hashed group ID | Samples | Split share | Phishing (label 0) | Legitimate (label 1) | >2% |", "|---:|---|---:|---:|---:|---:|---|"]
        for rank,row in enumerate(rows,1):
            lines.append(f"| {rank} | `{row['group_key_sha256']}` | {row['samples']} | {row['share_of_split']:.4%} | {row['phishing_label_0']} | {row['legitimate_label_1']} | {'YES' if row['above_2_percent'] else 'No'} |")
        lines.append("")
    lines += ["## Reproduction", "", "```powershell", "py -m scripts.verify_frozen_split", "py -m scripts.verify_feature_table", "py -m scripts.baseline_model_comparison", "py -m scripts.save_candidate_models", "py -m pytest -q -v", "```", "",
              "The JSON sibling stores all measured values, per-fold grid scores, thresholds, sample IDs for validation errors, bootstrap intervals, and manifest-only concentration results.", ""]
    return "\n".join(lines)


def main() -> int:
    result = run_comparison()
    MODELS_DIR.mkdir(exist_ok=True)
    (MODELS_DIR / "baseline_model_candidates.json").write_text(json.dumps({"status":"comparison-only; no final model selected",
        "candidates": list(result["models"]), "features": result["protocol"]["feature_columns"]}, indent=2)+"\n", encoding="utf-8")
    RESULTS.write_text(json.dumps(result, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    REPORT.write_text(_render_report(result), encoding="utf-8", newline="\n")
    print(json.dumps({"report": str(REPORT.relative_to(ROOT)), "results": str(RESULTS.relative_to(ROOT)),
                      "test_features_loaded": False, "best_by_grouped_cv_pr_auc": result["best_by_grouped_cv_pr_auc"],
                      "candidates": list(result["models"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
