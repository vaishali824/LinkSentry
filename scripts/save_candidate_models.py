"""Fit and store each candidate's TRAIN-selected configuration, without a final pick."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.base import clone

from scripts.baseline_model_comparison import (MODELS_DIR, RESULTS, load_train_validation,
                                               model_grids)


def main() -> int:
    result = json.loads(RESULTS.read_text(encoding="utf-8"))
    data = load_train_validation()
    grid = model_grids()
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    saved = {}
    for name, entries in result["grid_scores"].items():
        selected = max(entries, key=lambda item: item["mean_pr_auc"])["configuration"]
        estimator = next(est for label, est in grid[name] if label == selected)
        fitted = clone(estimator).fit(data.x_train, data.y_train)
        path = MODELS_DIR / f"candidate_{name}.joblib"
        joblib.dump(fitted, path, compress=3)
        saved[name] = {"configuration": selected, "artifact": path.name}
    metadata = {"status": "candidate artifacts only; no final model selected",
                "training_rows": len(data.y_train), "features": data.feature_names,
                "source_results": "reports/model_results_validation.json", "candidates": saved}
    (MODELS_DIR / "candidate_models_metadata.json").write_text(json.dumps(metadata, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
