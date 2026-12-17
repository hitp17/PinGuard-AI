import argparse
import json
import os
import shutil
from pathlib import Path
from typing import List, Tuple
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import mean_squared_error, r2_score

from risk_engine import PinGuardScoringEngine

FEEDBACK_FILE = Path("feedback_dataset.jsonl")
MODEL_OUTPUT_PATH = Path("pinguard_lgbm_model.txt")
BACKUP_MODEL_PATH = Path("pinguard_lgbm_model.txt.bak")


def load_analyst_feedback(filepath: Path) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Parses JSONL feedback entries, extracts feature vectors, and
    calculates supervisory target scores (0-100 scale).
    """
    if not filepath.exists() or filepath.stat().st_size == 0:
        raise FileNotFoundError(f"Feedback file '{filepath}' is empty or does not exist.")

    rows = []
    targets = []

    with open(filepath, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                print(f"[!] Warning: Skipping malformed JSON on line {line_num}")
                continue

            features = record.get("feature_vector", {})
            label = record.get("ground_truth_label")  # 1 (Malicious) or 0 (Benign)
            override_verdict = record.get("analyst_assigned_verdict", "").upper()

            if not features or label is None:
                continue

            # Ground truth risk score calibration:
            # - False positive marked BENIGN: target 10.0
            # - True positive marked MALICIOUS: target 90.0
            # - Custom SUSPICIOUS: target 50.0
            if override_verdict == "BENIGN" or label == 0:
                target_score = 10.0
            elif override_verdict == "SUSPICIOUS":
                target_score = 50.0
            else:
                target_score = 90.0

            # Ensure all expected feature columns are present and strictly typed
            row = {}
            for col in PinGuardScoringEngine.FEATURE_COLUMNS:
                val = features.get(col, 0)
                row[col] = float(val) if isinstance(val, (int, float)) else 0.0

            rows.append(row)
            targets.append(target_score)

    df_X = pd.DataFrame(rows, columns=PinGuardScoringEngine.FEATURE_COLUMNS)
    s_y = pd.Series(targets, dtype=float)

    return df_X, s_y


def run_retraining(min_samples: int = 5, learning_rate: float = 0.05, num_iterations: int = 25):
    print("=" * 65)
    print(" [*] Starting PinGuard AI Offline Model Retraining & Calibration")
    print("=" * 65)

    # 1. Load feedback dataset
    try:
        X_feedback, y_feedback = load_analyst_feedback(FEEDBACK_FILE)
    except Exception as err:
        print(f"[-] Retraining aborted: {err}")
        return

    sample_count = len(X_feedback)
    print(f"[+] Loaded {sample_count} verified analyst review records.")

    if sample_count < min_samples:
        print(
            f"[!] Not enough feedback samples to retrain safely "
            f"({sample_count}/{min_samples} required). Collect more reviews first."
        )
        return

    # 2. Acquire or bootstrap baseline model
    base_engine = PinGuardScoringEngine()
    
    if MODEL_OUTPUT_PATH.exists():
        print(f"[*] Loading existing deployed model weights from '{MODEL_OUTPUT_PATH}'...")
        base_booster = lgb.Booster(model_file=str(MODEL_OUTPUT_PATH))
    else:
        print("[*] No existing saved model file found. Exporting initial bootstrap baseline...")
        base_booster = base_engine.model.booster_
        base_booster.save_model(str(MODEL_OUTPUT_PATH))

    # Evaluate pre-retraining performance on feedback records
    preds_before = base_booster.predict(X_feedback)
    mse_before = mean_squared_error(y_feedback, preds_before)
    print(f"[*] Pre-retraining Feedback MSE:  {mse_before:.2f}")

    # 3. Incremental fine-tuning (Warm-Start Continuation)
    train_data = lgb.Dataset(
        X_feedback, 
        label=y_feedback, 
        feature_name=PinGuardScoringEngine.FEATURE_COLUMNS,
        free_raw_data=False
    )

    params = {
        "objective": "regression",
        "metric": "l2",
        "learning_rate": learning_rate,
        "max_depth": 4,
        "num_leaves": 15,
        "verbosity": -1,
        "seed": 42,
    }

    print(f"[*] Running {num_iterations} additional boosting rounds with learning_rate={learning_rate}...")
    updated_booster = lgb.train(
        params=params,
        train_set=train_data,
        num_boost_round=num_iterations,
        init_model=base_booster,  # Continues from existing weights
        keep_training_booster=True,
    )

    # 4. Evaluate post-retraining performance
    preds_after = updated_booster.predict(X_feedback)
    mse_after = mean_squared_error(y_feedback, preds_after)
    improvement = mse_before - mse_after
    print(f"[+] Post-retraining Feedback MSE: {mse_after:.2f}")
    print(f"[+] Model Loss Reduction:        {improvement:+.2f} points")

    # 5. Backup current model and atomically write the updated model
    if MODEL_OUTPUT_PATH.exists():
        shutil.copyfile(MODEL_OUTPUT_PATH, BACKUP_MODEL_PATH)
        print(f"[+] Backed up prior model to '{BACKUP_MODEL_PATH}'")

    updated_booster.save_model(str(MODEL_OUTPUT_PATH))
    print(f"[+] Successfully exported updated model to '{MODEL_OUTPUT_PATH}'")

    # Print updated top feature importances
    importance = updated_booster.feature_importance(importance_type="gain")
    print("\n--- Top Feature Importances (Gain) ---")
    feat_imp = sorted(zip(PinGuardScoringEngine.FEATURE_COLUMNS, importance), key=lambda x: x[1], reverse=True)
    for feat, imp in feat_imp[:6]:
        print(f"  • {feat:<28}: {imp:.2f}")
    print("=" * 65)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PinGuard AI Model Retraining Engine")
    parser.add_argument("--min-samples", type=int, default=3, help="Minimum feedback rows required to train.")
    parser.add_argument("--rounds", type=int, default=20, help="Number of incremental boosting rounds.")
    parser.add_argument("--lr", type=float, default=0.05, help="Learning rate for incremental fine-tuning.")
    args = parser.parse_args()

    run_retraining(
        min_samples=args.min_samples,
        num_iterations=args.rounds,
        learning_rate=args.lr
    )