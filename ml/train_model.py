"""Train, validate, compare, evaluate, and export the 6-class URL classifier.

Key safeguards:
- 5-fold StratifiedGroupKFold grouped by registered_domain (zero data leakage).
- Evaluates both RandomForestClassifier and ExtraTreesClassifier candidates on
  the validation split, selecting the highest macro-F1 model (tie-break by
  compactness/generalization).
- Exports exact decision trees to src/data/rfModel.json for native browser
  inference and writes full metrics + confusion matrix to src/data/mlModelMetrics.json.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold

from features import CLASS_NAMES, FEATURE_NAMES, extract_feature_vector

ROOT = Path(__file__).resolve().parent.parent
ML_DIR = Path(__file__).resolve().parent
DATA_OUT = ROOT / "src" / "data"


def export_tree(tree_estimator) -> Dict[str, Any]:
    """Serialize a single sklearn DecisionTreeClassifier into compact JSON."""
    t = tree_estimator.tree_
    nodes: List[List[Any]] = []
    for i in range(t.node_count):
        if t.children_left[i] == -1:  # leaf node
            counts = t.value[i][0]
            total = float(counts.sum()) or 1.0
            probs = [round(float(c / total), 5) for c in counts]
            nodes.append([-1, probs])
        else:
            nodes.append([
                int(t.feature[i]),
                round(float(t.threshold[i]), 6),
                int(t.children_left[i]),
                int(t.children_right[i]),
            ])
    return {"nodes": nodes}


def main() -> None:
    dataset_path = ML_DIR / "dataset.csv"
    if not dataset_path.exists():
        raise FileNotFoundError(
            f"{dataset_path} not found. Run `python ml/build_dataset.py` first."
        )

    df = pd.read_csv(dataset_path)
    label_to_idx = {name: i for i, name in enumerate(CLASS_NAMES)}

    X = np.array([extract_feature_vector(u) for u in df["url"].astype(str)], dtype=np.float32)
    y = np.array([label_to_idx[lbl] for lbl in df["label"].astype(str)], dtype=np.int32)
    groups = df["registered_domain"].astype(str).values

    # 5-fold StratifiedGroupKFold -> fold 0 = test (20%), fold 1 = val (20%), folds 2-4 = train (60%)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    folds = list(sgkf.split(X, y, groups))
    test_idx = folds[0][1]
    val_idx = folds[1][1]
    all_idx = np.arange(len(df))
    train_idx = np.setdiff1d(all_idx, np.concatenate([test_idx, val_idx]))

    # Assert strict zero domain leakage across splits
    train_doms = set(groups[train_idx])
    val_doms = set(groups[val_idx])
    test_doms = set(groups[test_idx])
    assert len(train_doms & val_doms) == 0, "Data leakage between train and validation!"
    assert len(train_doms & test_doms) == 0, "Data leakage between train and test!"
    assert len(val_doms & test_doms) == 0, "Data leakage between validation and test!"

    X_train, y_train = X[train_idx], y[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    candidates = [
        ("RandomForestClassifier", {"n_estimators": 50, "max_depth": 12, "min_samples_leaf": 2}),
        ("RandomForestClassifier", {"n_estimators": 65, "max_depth": 14, "min_samples_leaf": 1}),
        ("ExtraTreesClassifier", {"n_estimators": 60, "max_depth": 14, "min_samples_leaf": 1}),
    ]

    best_model = None
    best_model_name = ""
    best_val_f1 = -1.0
    best_params: Dict[str, Any] = {}

    for model_name, params in candidates:
        if model_name == "RandomForestClassifier":
            clf = RandomForestClassifier(
                n_estimators=params["n_estimators"],
                max_depth=params["max_depth"],
                min_samples_leaf=params["min_samples_leaf"],
                class_weight="balanced",
                random_state=42,
                n_jobs=-1,
            )
        else:
            clf = ExtraTreesClassifier(
                n_estimators=params["n_estimators"],
                max_depth=params["max_depth"],
                min_samples_leaf=params["min_samples_leaf"],
                class_weight="balanced",
                random_state=42,
                n_jobs=-1,
            )
        clf.fit(X_train, y_train)
        val_pred = clf.predict(X_val)
        val_acc = accuracy_score(y_val, val_pred)
        val_f1 = f1_score(y_val, val_pred, average="macro", zero_division=0)
        print(
            f"Candidate {model_name} {params} -> val_acc={val_acc:.4f}, val_macro_f1={val_f1:.4f}"
        )
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_model = clf
            best_model_name = model_name
            best_params = params

    assert best_model is not None

    val_pred = best_model.predict(X_val)
    test_pred = best_model.predict(X_test)

    val_metrics = {
        "samples": int(len(y_val)),
        "accuracy": round(float(accuracy_score(y_val, val_pred)), 4),
        "precision_macro": round(float(precision_score(y_val, val_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_val, val_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_val, val_pred, average="macro", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_val, val_pred, average="weighted", zero_division=0)), 4),
    }

    test_metrics = {
        "samples": int(len(y_test)),
        "accuracy": round(float(accuracy_score(y_test, test_pred)), 4),
        "precision_macro": round(float(precision_score(y_test, test_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_test, test_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_test, test_pred, average="macro", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_test, test_pred, average="weighted", zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_test, test_pred, labels=list(range(len(CLASS_NAMES)))).tolist(),
    }

    report = classification_report(
        y_test, test_pred, labels=list(range(len(CLASS_NAMES))), target_names=CLASS_NAMES, output_dict=True, zero_division=0
    )
    per_class = {
        cls: {
            "precision": round(float(report[cls]["precision"]), 4),
            "recall": round(float(report[cls]["recall"]), 4),
            "f1": round(float(report[cls]["f1-score"]), 4),
            "support": int(report[cls]["support"]),
        }
        for cls in CLASS_NAMES
    }

    importances = sorted(
        [
            {"feature": name, "importance": round(float(imp), 4)}
            for name, imp in zip(FEATURE_NAMES, best_model.feature_importances_)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    print(f"\nSelected Model: {best_model_name} {best_params}")
    print("\n=== HELD-OUT TEST SET REPORT (ZERO DOMAIN LEAKAGE) ===")
    print(classification_report(y_test, test_pred, target_names=CLASS_NAMES, zero_division=0))
    print("Confusion Matrix:\n", np.array(test_metrics["confusion_matrix"]))

    DATA_OUT.mkdir(parents=True, exist_ok=True)

    rf_payload = {
        "model_type": best_model_name,
        "sklearn_version": __import__("sklearn").__version__,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": FEATURE_NAMES,
        "class_names": CLASS_NAMES,
        "n_estimators": len(best_model.estimators_),
        "trees": [export_tree(est) for est in best_model.estimators_],
    }
    rf_path = DATA_OUT / "rfModel.json"
    rf_path.write_text(json.dumps(rf_payload, separators=(",", ":")), encoding="utf-8")

    metrics_payload = {
        "model_type": f"Scikit-learn {best_model_name}",
        "split_strategy": "StratifiedGroupKFold (5 folds grouped by registered domain — zero domain leakage)",
        "trained_at": rf_payload["trained_at"],
        "hyperparameters": {**best_params, "class_weight": "balanced"},
        "dataset": {
            "total_samples": int(len(df)),
            "train_samples": int(len(y_train)),
            "validation_samples": int(len(y_val)),
            "test_samples": int(len(y_test)),
            "unique_domains": int(len(set(groups))),
            "train_domains": int(len(train_doms)),
            "validation_domains": int(len(val_doms)),
            "test_domains": int(len(test_doms)),
            "class_counts": {k: int((df["label"] == k).sum()) for k in CLASS_NAMES},
        },
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "per_class_test_metrics": per_class,
        "top_features": importances[:10],
        "class_names": CLASS_NAMES,
    }
    metrics_path = DATA_OUT / "mlModelMetrics.json"
    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    # Export 24 parity check vectors spanning all 6 classes
    parity_samples = []
    for idx in np.linspace(0, len(df) - 1, 24, dtype=int):
        u = str(df.iloc[idx]["url"])
        fv = [round(float(v), 6) for v in extract_feature_vector(u)]
        probs = [round(float(p), 5) for p in best_model.predict_proba(np.array([fv], dtype=np.float32))[0]]
        parity_samples.append({"url": u, "features": fv, "probs": probs})
    (ML_DIR / "parity_check.json").write_text(json.dumps(parity_samples, indent=2), encoding="utf-8")

    print(f"\nExported model ({rf_path.stat().st_size / 1024:.1f} KB) to {rf_path}")
    print(f"Exported metrics to {metrics_path}")


if __name__ == "__main__":
    main()
