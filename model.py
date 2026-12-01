# importing the necessary libraries
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# Paths
MODEL_PATH  = "models/isolation_forest.joblib"
SCALER_PATH = "models/scaler.joblib"
DATA_PATH   = "data/features.parquet"

# Features the model trains on (no timestamp)
FEATURE_COLS = [
    "failed_ssh",
    "accepted_ssh",
    "sudo_count",
    "new_user",
    "service_start",
    "service_stop",
    "other_events",
    "total_events",
    "new_open_ports",
    "total_open_ports",
    "active_connections",
    "cpu_max",
    "mem_max",
    "proc_count",
]

def load_training_data():
    """
    Load the feature dataset from Parquet.
    Returns a cleaned DataFrame ready for training.
    """
    if not os.path.exists(DATA_PATH):
        print("[model] No training data found at data/features.parquet")
        print("[model] Run features.py for at least a few minutes first.")
        return None

    df = pd.read_parquet(DATA_PATH)

    # Keep only the numeric feature columns
    df = df[FEATURE_COLS].dropna()

    print(f"[model] Loaded {len(df)} rows of training data.")
    return df

def train(df):
    """
    Train an Isolation Forest on the feature DataFrame.
    Also fits a StandardScaler so all features are on the same scale.

    contamination=0.01 means the model expects about 1% of
    training data to be anomalies (edge cases in normal behaviour).
    """
    print("[model] Scaling features...")
    scaler = StandardScaler()
    X = scaler.fit_transform(df[FEATURE_COLS])

    print("[model] Training Isolation Forest...")
    clf = IsolationForest(
        n_estimators=100,       # 100 decision trees
        contamination=0.01,     # expect ~1% anomalies in training data
        random_state=42,        # reproducible results
        n_jobs=-1,              # use all CPU cores
    )
    clf.fit(X)

    # Save both model and scaler to disk
    joblib.dump(clf, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    print(f"[model] Model saved  → {MODEL_PATH}")
    print(f"[model] Scaler saved → {SCALER_PATH}")
    return clf, scaler

def load_model():
    """
    Load a previously trained model and scaler from disk.
    Returns (model, scaler) or (None, None) if not found.
    """
    if not os.path.exists(MODEL_PATH) or not os.path.exists(SCALER_PATH):
        print("[model] No saved model found. Train first with: python3 model.py")
        return None, None

    clf    = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    print("[model] Model and scaler loaded from disk.")
    return clf, scaler

def score(clf, scaler, vector):
    """
    Score a single feature vector.

    Isolation Forest returns:
      -1 → anomaly
      +1 → normal

    We also extract the raw anomaly score (more negative = more anomalous).
    Returns a dict with the prediction and score.
    """
    # Build a single-row DataFrame so column order is guaranteed
    df_row = pd.DataFrame([vector])[FEATURE_COLS].fillna(0)
    X = scaler.transform(df_row)

    prediction    = clf.predict(X)[0]          # -1 or +1
    anomaly_score = clf.decision_function(X)[0] # negative = more anomalous

    return {
        "prediction":    int(prediction),       # -1 = anomaly, 1 = normal
        "anomaly_score": round(float(anomaly_score), 4),
        "is_anomaly":    prediction == -1,
    }

def evaluate(clf, scaler, df):
    """
    Run the model over the full training dataset and print
    how many rows it flagged as anomalies.
    Useful to check the model is behaving sensibly.
    """
    X = scaler.transform(df[FEATURE_COLS])
    preds = clf.predict(X)
    scores = clf.decision_function(X)

    n_anomalies = (preds == -1).sum()
    n_total     = len(preds)

    print(f"\n[model] Evaluation on training data:")
    print(f"        Total rows   : {n_total}")
    print(f"        Flagged      : {n_anomalies} ({100*n_anomalies/n_total:.1f}%)")
    print(f"        Score range  : {scores.min():.4f} to {scores.max():.4f}")
    print(f"        Mean score   : {scores.mean():.4f}")

    # Show the top 5 most anomalous rows
    df = df.copy()
    df["anomaly_score"] = scores
    df["prediction"]    = preds
    top5 = df.nsmallest(5, "anomaly_score")
    print(f"\n[model] Top 5 most anomalous rows in training data:")
    print(top5[["anomaly_score", "failed_ssh", "sudo_count",
                "new_open_ports", "cpu_max"]].to_string())

# Run this file directly to train the model 
if __name__ == "__main__":
    df = load_training_data()
    if df is not None:
        clf, scaler = train(df)
        evaluate(clf, scaler, df)