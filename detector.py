# importing required libraries
import time
import threading
import sqlite3
import os
from datetime import datetime
from model import load_model, score, FEATURE_COLS
from features import build_feature_vector, _drain_queue, WINDOW_SIZE
from collector import get_network_snapshot, get_process_snapshot

# SQLite database to store all detections
DB_PATH = "data/detections.db"

# Anomaly score threshold — lower = stricter 
# Isolation Forest scores below this are flagged as anomalies
SCORE_THRESHOLD = -0.02

def init_db():
    """Create the detections table if it doesn't exist yet."""
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS detections (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp     TEXT,
            is_anomaly    INTEGER,
            anomaly_score REAL,
            prediction    INTEGER,
            failed_ssh    REAL,
            sudo_count    REAL,
            new_open_ports REAL,
            cpu_max       REAL,
            total_events  REAL,
            raw_vector    TEXT
        )
    """)
    conn.commit()
    conn.close()
    print("[detector] Database initialised.")

def save_detection(vector, result):
    """Save a scored vector to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        INSERT INTO detections (
            timestamp, is_anomaly, anomaly_score, prediction,
            failed_ssh, sudo_count, new_open_ports, cpu_max,
            total_events, raw_vector
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        vector.get("timestamp"),              #from the feature
        int(result["is_anomaly"]),            #from the model
        result["anomaly_score"],
        result["prediction"],
        vector.get("failed_ssh", 0),
        vector.get("sudo_count", 0),
        vector.get("new_open_ports", 0),
        vector.get("cpu_max", 0),
        vector.get("total_events", 0),
        str(vector),
    ))
    conn.commit()
    conn.close()

def get_recent_detections(limit=50):
    """Fetch the most recent detections — used by the dashboard."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("""
        SELECT * FROM detections
        ORDER BY id DESC LIMIT ?   #new to old
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def print_result(vector, result):
    """Print a colour-coded result to the terminal."""
    ts    = vector.get("timestamp", "")[:19]
    score = result["anomaly_score"]

    if result["is_anomaly"]:
        status = "🚨 ANOMALY"
    else:
        status = "✅ normal "

    print(
        f"[detector] {ts} | {status} | "
        f"score={score:+.4f} | "
        f"failed_ssh={int(vector.get('failed_ssh',0))} "
        f"sudo={int(vector.get('sudo_count',0))} "
        f"new_ports={int(vector.get('new_open_ports',0))} "
        f"cpu={vector.get('cpu_max',0):.1f}%"
    )

def run_detector(alert_callback=None):
    """
    Main detection loop.
    Every WINDOW_SIZE seconds:
      1. Drain the event queue and take system snapshots
      2. Build a feature vector
      3. Score it with the trained model
      4. Save result to database
      5. Call alert_callback if anomaly detected
    """
    clf, scaler = load_model() #clf= trained model, scaler= data scaler
    if clf is None:
        print("[detector] Cannot start — no trained model found.")
        print("[detector] Run: python3 model.py first.")
        return

    init_db()
    print(f"[detector] Detection loop started (window = {WINDOW_SIZE}s)")
    print(f"[detector] Anomaly threshold = {SCORE_THRESHOLD}")

    while True:
        time.sleep(WINDOW_SIZE)

        # Build feature vector from current window
        events    = _drain_queue()
        net_snap  = get_network_snapshot()
        proc_snap = get_process_snapshot()
        vector    = build_feature_vector(events, net_snap, proc_snap)

        # Score it
        result = score(clf, scaler, vector)

        # Override Isolation Forest label with our threshold too
        # (gives us finer control than contamination alone)
        if result["anomaly_score"] < SCORE_THRESHOLD:
            result["is_anomaly"] = True
            result["prediction"] = -1

        # Save to database
        save_detection(vector, result)

        # Print to terminal
        print_result(vector, result)

        # Fire alert if anomaly and callback provided
        if result["is_anomaly"] and alert_callback:
            alert_callback(vector, result)

# Quick test — run detector standalone
if __name__ == "__main__":
    from collector import start_collector
    obs = start_collector()
    try:
        run_detector()
    except KeyboardInterrupt:
        obs.stop()
    obs.join()