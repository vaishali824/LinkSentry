"""Write descriptive feature summaries and train-only univariate shortcut diagnostics."""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd


def best_single_threshold(values: pd.Series, labels: pd.Series) -> tuple[float | None, str, float | None]:
    """Best two-bin majority-label agreement; descriptive, not model evaluation."""
    frame = pd.DataFrame({"x": pd.to_numeric(values, errors="coerce"), "y": labels}).dropna()
    if frame.empty or frame["x"].nunique() < 2:
        return None, "constant_or_missing", None
    grouped = frame.groupby("x", sort=True)["y"].agg(["count", "sum"])
    n0 = int((frame["y"] == 0).sum())
    n1 = int((frame["y"] == 1).sum())
    left_n = left_1 = 0
    best = -1
    best_threshold: float | None = None
    for x, row in grouped.iloc[:-1].iterrows():
        left_n += int(row["count"])
        left_1 += int(row["sum"])
        right_n = len(frame) - left_n
        right_1 = n1 - left_1
        agree = max(left_1, left_n - left_1) + max(right_1, right_n - right_1)
        if agree > best:
            best = agree
            best_threshold = float(x)
    return best_threshold, "left_and_right_majority", best / len(frame)


def create_report(feature_csv: Path, output: Path) -> None:
    frame = pd.read_csv(feature_csv)
    label_col = "internal_phishing_label"
    excluded = {"sample_id", "original_label", label_col, "assigned_split"}
    features = [c for c in frame.columns if c not in excluded]
    lines = [
        "# Feature Table Descriptive and Shortcut Risk Report", "",
        "Descriptive statistics only; this is not model evaluation. No model was trained. The single-feature diagnostic is selected and measured only on TRAIN: for each numeric feature, it finds one cut and assigns each side its majority label, then reports the fraction of training rows agreeing with those two majority labels. This is a dataset shortcut screen, not a validated classifier or generalization estimate.", "",
        f"Feature table: `{feature_csv.as_posix()}`", f"Rows: {len(frame)}", "",
        "Internal label mapping: 1 = phishing, 0 = legitimate.", "",
        "## Per-split missingness and label means", "",
        "Boolean features are summarized as fractions (means); integer/float features as arithmetic means. Missing counts include pandas NaN values.", "",
        "| Feature | Split | Missing/NaN | Mean phishing (label 1) | Mean legitimate (label 0) |", "|---|---:|---:|---:|---:|",
    ]
    for feature in features:
        for split in ("train", "validation", "test"):
            part = frame[frame.assigned_split == split]
            miss = int(part[feature].isna().sum())
            means = []
            for label in (1, 0):
                vals = pd.to_numeric(part.loc[part[label_col] == label, feature], errors="coerce")
                means.append("NA" if vals.notna().sum() == 0 else f"{vals.mean():.6g}")
            lines.append(f"| `{feature}` | {split} | {miss} | {means[0]} | {means[1]} |")
    lines += ["", "## TRAIN-only single-feature threshold screen", "",
              "Near-separation flag threshold: at least 99% training agreement under the two-bin majority-label diagnostic. A flag may indicate a dataset shortcut or collection artifact; it is not evidence of useful held-out performance.", "",
              "| Feature | Cut (left side x ≤ cut) | Diagnostic | TRAIN agreement | Shortcut risk |", "|---|---:|---|---:|---|"]
    train = frame[frame.assigned_split == "train"]
    for feature in features:
        threshold, method, agreement = best_single_threshold(train[feature], train[label_col])
        threshold_text = "—" if threshold is None else f"{threshold:.8g}"
        agreement_text = "—" if agreement is None else f"{agreement:.4%}"
        flag = "FLAG ≥99%" if agreement is not None and agreement >= 0.99 else "—"
        lines.append(f"| `{feature}` | {threshold_text} | {method} | {agreement_text} | {flag} |")
    lines += ["", "## Interpretation limits", "",
              "The threshold scan uses labels and feature values from TRAIN solely to identify suspiciously strong individual signals. It does not estimate model quality, does not use validation/test labels to choose a cut, and must not be reported as accuracy or predictive performance. Potential causes include label encoding, source-specific formatting, collection-time differences, duplicate/near-duplicate artifacts, or a genuinely strong lexical correlation. Review any flagged feature and dataset provenance before deciding whether to retain it.", ""]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feature_csv", type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/FEATURE_SHORTCUT_RISK.md"))
    args = parser.parse_args()
    create_report(args.feature_csv, args.output)
    print(f"Descriptive report written: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
