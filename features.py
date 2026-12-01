# importing libraries
import time
import threading
import pandas as pd
from datetime import datetime
from collections import defaultdict
from collector import event_queue, get_network_snapshot, get_process_snapshot
#the main idea to build a parquet file with the features extracted from the logs and the system snapshots. The features are built every WINDOW_SIZE seconds, and they include counts of different event types, network information, and process information. The feature vectors are stored in a buffer and can be saved to a Parquet file for later analysis.

# How often to build a feature vector (seconds) 
WINDOW_SIZE = 60

# Storing completed feature rows here
feature_buffer = []
feature_lock = threading.Lock()

#  Tracking previous port list to detect new ports 
_prev_ports = set()

def _count_events(events):
    """Count each event type from the collected window."""
    counts = defaultdict(int)
    for e in events:
        counts[e["type"]] += 1
    return counts

def build_feature_vector(events, net_snap, proc_snap):
    """
    Turn raw events + snapshots into a single flat dictionary
    of numbers. This is one row that the ML model will read.
    """
    global _prev_ports

    counts = _count_events(events)
    current_ports = set(net_snap["listening_ports"])

    # Ports that weren't open in the previous window
    new_ports = current_ports - _prev_ports
    _prev_ports = current_ports

    vector = {
        "timestamp":            datetime.now().isoformat(),

        # Log-based features 
        "failed_ssh":           counts["failed_ssh"],
        "accepted_ssh":         counts["accepted_ssh"],
        "sudo_count":           counts["sudo"],
        "new_user":             counts["new_user"],
        "service_start":        counts["service_start"],
        "service_stop":         counts["service_stop"],
        "other_events":         counts["other"],
        "total_events":         len(events),

        # Network features 
        "new_open_ports":       len(new_ports),
        "total_open_ports":     len(current_ports),
        "active_connections":   net_snap["active_connections"],

        # Process features
        "cpu_max":              proc_snap["cpu_max"],
        "mem_max":              proc_snap["mem_max"],
        "proc_count":           proc_snap["proc_count"],
    }

    return vector

def _drain_queue():
    """Pull all events currently sitting in the queue."""
    events = []
    while not event_queue.empty():
        try:
            events.append(event_queue.get_nowait())
        except Exception:
            break
    return events

def run_feature_extractor(save_to_file=True):
    """
    Main loop — every WINDOW_SIZE seconds:
      1. Drain the event queue
      2. Take network + process snapshots
      3. Build a feature vector
      4. Store it in feature_buffer and optionally save to Parquet
    """
    print(f"[features] Feature extractor started (window = {WINDOW_SIZE}s)")
    while True:
        time.sleep(WINDOW_SIZE)

        events    = _drain_queue()
        net_snap  = get_network_snapshot()
        proc_snap = get_process_snapshot()

        vector = build_feature_vector(events, net_snap, proc_snap)

        with feature_lock:
            feature_buffer.append(vector)

        print(f"[features] Vector built → failed_ssh={vector['failed_ssh']} "
              f"sudo={vector['sudo_count']} "
              f"new_ports={vector['new_open_ports']} "
              f"cpu_max={vector['cpu_max']:.1f}% "
              f"total_events={vector['total_events']}")

        if save_to_file:
            _save_to_parquet(vector)

def _save_to_parquet(vector):
    """Append the vector as a new row in the Parquet dataset."""
    import os
    path = "data/features.parquet"
    df_new = pd.DataFrame([vector])

    if os.path.exists(path):
        df_old = pd.read_parquet(path)
        df = pd.concat([df_old, df_new], ignore_index=True)
    else:
        df = df_new

    df.to_parquet(path, index=False)

def get_feature_buffer():
    """Return a copy of all vectors collected so far this session."""
    with feature_lock:
        return list(feature_buffer)

# Quick test
if __name__ == "__main__":
    from collector import start_collector
    obs = start_collector()
    try:
        run_feature_extractor(save_to_file=True)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()