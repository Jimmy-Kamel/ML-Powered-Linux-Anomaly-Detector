# Linux Host ML Anomaly Detector



This tool watches `/var/log/auth.log` and `/var/log/syslog` in real time using `watchdog`, tracking SSH login attempts, `sudo` commands, user creation, and service changes. Every 60 seconds, it combines those log counts with `psutil` snapshots of listening ports, established connections, total process count, and peak per-process CPU (`cpu_max`) and memory (`mem_max`) usage into a 14-feature vector.



Each window is scaled with `StandardScaler` and scored by a trained `IsolationForest` model (`contamination=0.01`) against a `-0.02` anomaly threshold. Detections are saved to `data/detections.db`, printed to the terminal when an anomaly triggers, and graphed on a local Flask and Chart.js dashboard on port 5000.



## Usage



1. Install dependencies:

   ```bash

   pip install -r requirements.txt

