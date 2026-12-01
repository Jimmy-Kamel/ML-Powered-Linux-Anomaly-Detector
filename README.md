# ML-Powered Linux Anomaly Detector

This tool watches `/var/log/auth.log` and `/var/log/syslog` in real time using `watchdog`, tracking SSH login attempts, `sudo` commands, user creation, and service changes. Every 60 seconds, it combines those log counts with `psutil` snapshots of listening ports, established connections, total process count, and peak per-process CPU (`cpu_max`) and memory (`mem_max`) usage into a 14-feature vector.

Each window is scaled with `StandardScaler` and scored by a trained `IsolationForest` model (`contamination=0.01`) against a `-0.02` anomaly threshold. Detections are saved to `data/detections.db`, printed to the terminal when an anomaly triggers, and graphed on a local Flask and Chart.js dashboard on port 5000.

## Usage

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Collect baseline activity (data/features.parquet):
   ```bash
   python3 features.py
   ```
3. Train the Isolation Forest model (models/isolation_forest.joblib and models/scaler.joblib):
   ```bash
   python3 model.py
   ```
4. Run the detector and web dashboard (http://localhost:5000):
   ```bash
   python3 main.py
   ```
## Project Structure

- `main.py` — Entry point that checks for a trained model, starts log collection, and runs the feature extractor, detector, and Flask dashboard in background threads.
- `collector.py` — Tails `/var/log/auth.log` and `/var/log/syslog` with `watchdog` and captures network and process snapshots via `psutil`.
- `features.py` — Aggregates 60-second windows into 14-feature vectors and appends them to `data/features.parquet`.
- `model.py` — Scales features with `StandardScaler`, trains the `IsolationForest` model (`contamination=0.01`), saves artifacts to `models/`, and evaluates training scores.
- `detector.py` — Scores live feature windows against the `-0.02` threshold, writes results to `data/detections.db`, and triggers alerts.
- `alerts.py` — Prints formatted anomaly alerts to the terminal (extensible for email or Telegram).
- `dashboard.py` — Serves a Flask and Chart.js web interface on port `5000` with 30-second auto-refresh.

## Permissions & Environment Notes

- **Linux-only log paths:** `collector.py` reads `/var/log/auth.log` and `/var/log/syslog`, so it must run on a Debian/Ubuntu-based Linux host (or have `LOG_FILES` adjusted for distributions using `/var/log/secure` or `journald`).
- **Read access to system logs:** Run under a user in the `adm` group or with appropriate read permissions on `/var/log/auth.log` and `/var/log/syslog`.
- **Network exposure:** `dashboard.py` binds to `0.0.0.0:5000` without authentication; keep it on a trusted local network or behind a reverse proxy/SSH tunnel rather than exposing port `5000` directly to the internet.

## Known Limitations & Roadmap

- **Shared queue between threads:** `features.py` and `detector.py` currently drain `event_queue` independently every 60 seconds; unifying queue consumption into a single window producer will prevent one loop from starving the other.
- **External notifications:** Extend `alerts.py` to send webhook, Telegram, or email notifications alongside terminal output.
