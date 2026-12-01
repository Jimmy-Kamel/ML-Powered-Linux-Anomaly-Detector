import threading
import time
import os
import sys

from collector  import start_collector
from features   import run_feature_extractor
from detector   import run_detector
from alerts     import alert
from dashboard  import app

# ── Banner ────────────────────────────────────────────────────
BANNER = """

collector  → watching /var/log/auth.log
→ watching /var/log/syslog
features   → building vectors every 60
dashboard  → http://localhost:5000 s  
detector   → Isolation Forest scoring
"""





def start_feature_thread():
    """Run the feature extractor in a background thread."""
    t = threading.Thread(
        target=run_feature_extractor,
        kwargs={"save_to_file": True},
        daemon=True, # when the features finished it finishes
        name="FeatureExtractor"
    )
    t.start()
    print("[main] Feature extractor thread started.")
    return t

def start_detector_thread():
    """Run the detector in a background thread."""
    t = threading.Thread(
        target=run_detector,
        kwargs={"alert_callback": alert},
        daemon=True,
        name="Detector"
    )
    t.start()
    print("[main] Detector thread started.")
    return t

def start_dashboard_thread():
    """Run the Flask dashboard in a background thread."""
    t = threading.Thread(
        target=lambda: app.run(
            host="0.0.0.0",
            port=5000,
            debug=False,
            use_reloader=False   # must be False inside a thread
        ),
        daemon=True,
        name="Dashboard"
    )
    t.start()
    print("[main] Dashboard started → http://localhost:5000")
    return t

def check_model_exists():
    """
    Make sure a trained model exists before starting.
    If not, guide the user to train one first.
    """
    if not os.path.exists("models/isolation_forest.joblib"):
        print("\n[main] ❌ No trained model found.")
        print("[main]    Run this first:  python3 model.py")
        print("[main]    Then start again: python3 main.py\n")
        sys.exit(1)

def main():
    print(BANNER)

    # ── Pre-flight check ─────────────────────────────────────
    check_model_exists()

    # ── Step 1: Start log collector ──────────────────────────
    print("[main] Starting log collector...")
    observer = start_collector()

    # Small delay so collector is ready before features start
    time.sleep(2)

    # ── Step 2: Start feature extractor ──────────────────────
    feature_thread = start_feature_thread()

    # ── Step 3: Start anomaly detector ───────────────────────
    detector_thread = start_detector_thread()

    # ── Step 4: Start web dashboard ──────────────────────────
    dashboard_thread = start_dashboard_thread()

    print("\n[main] ✅ All systems running.")
    print("[main]    Open your browser → http://localhost:5000")
    print("[main]    Press Ctrl+C to stop.\n")

    # ── Keep main thread alive ────────────────────────────────
    try:
        while True:
            time.sleep(5)

            # Print a heartbeat every 5 minutes
            if int(time.time()) % 300 == 0:
                alive = [
                    feature_thread.is_alive(),
                    detector_thread.is_alive(),
                    dashboard_thread.is_alive(),
                ]
                print(f"[main] Heartbeat — threads alive: "
                      f"features={alive[0]} "
                      f"detector={alive[1]} "
                      f"dashboard={alive[2]}")

    except KeyboardInterrupt:
        print("\n[main] Shutting down...")
        observer.stop()
        observer.join()
        print("[main] Stopped. Goodbye.")

if __name__ == "__main__":
    main()