# importing the libraries
import re
import queue
import threading
import subprocess
import psutil
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Thread-safe queue : other modules read events from here
event_queue = queue.Queue()

#  Log files to monitor 
LOG_FILES = [
    "/var/log/auth.log",
    "/var/log/syslog",
]

# Regex patterns to extract useful events
PATTERNS = {
    "failed_ssh":      re.compile(r"Failed password for .+ from (\S+)"),
    "accepted_ssh":    re.compile(r"Accepted password|Accepted publickey"),
    "new_user":        re.compile(r"useradd|adduser"),
    "sudo":            re.compile(r"sudo:.*COMMAND="),
    "service_start":   re.compile(r"Started|starting"),
    "service_stop":    re.compile(r"Stopped|stopping"),
}

# Tailing the end by reading the file from the end (like tail -f)
class LogTailer(FileSystemEventHandler):
    def __init__(self, filepath):
        self.filepath = filepath
        self._pos = self._get_end_pos()

    def _get_end_pos(self):
        try:
            with open(self.filepath, "r") as f:
                f.seek(0, 2)        # seek to find end of file
                return f.tell()
        except FileNotFoundError:
            return 0
# 
    def on_modified(self, event):
        if event.src_path != self.filepath: # looking for changes in the specific file
            return
        try:
            with open(self.filepath, "r", errors="replace") as f:
                f.seek(self._pos)
                new_lines = f.readlines()
                self._pos = f.tell()
            for line in new_lines:
                self._parse(line.strip())
        except Exception as e:
            print(f"[collector] Error reading {self.filepath}: {e}")

    def _parse(self, line):
        if not line:
            return
        timestamp = datetime.now().isoformat()
        for event_type, pattern in PATTERNS.items():
            if pattern.search(line):
                event_queue.put({                
                    "timestamp": timestamp,
                    "source":    self.filepath, # queue
                    "type":      event_type,
                    "raw":       line,
                })
                return
        # Put unmatched lines too so feature extractor sees all activity
        event_queue.put({
            "timestamp": timestamp,
            "source":    self.filepath,
            "type":      "other",
            "raw":       line,
        })

#  Network snapshot — open ports + active connections
def get_network_snapshot():
    snapshot = {
        "timestamp":         datetime.now().isoformat(),
        "listening_ports":   set(),
        "active_connections": 0,
    }
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN":
                snapshot["listening_ports"].add(conn.laddr.port)
            elif conn.status == "ESTABLISHED":
                snapshot["active_connections"] += 1
        snapshot["listening_ports"] = list(snapshot["listening_ports"])
    except Exception as e:
        print(f"[collector] Network snapshot error: {e}")
    return snapshot

#  Process snapshot — top CPU consumers
def get_process_snapshot():
    snapshot = {
        "timestamp":  datetime.now().isoformat(),
        "cpu_max":    0.0,
        "mem_max":    0.0,
        "proc_count": 0,
    }
    try:
        procs = list(psutil.process_iter(["cpu_percent", "memory_percent"]))
        snapshot["proc_count"] = len(procs)
        cpu_vals = [p.info["cpu_percent"] or 0 for p in procs]
        mem_vals = [p.info["memory_percent"] or 0 for p in procs]
        snapshot["cpu_max"] = max(cpu_vals) if cpu_vals else 0.0
        snapshot["mem_max"] = max(mem_vals) if mem_vals else 0.0
    except Exception as e:
        print(f"[collector] Process snapshot error: {e}")
    return snapshot

#  Start watching all log files
def start_collector():
    observer = Observer()
    for log_path in LOG_FILES:
        tailer = LogTailer(log_path)
        # Watch the directory containing the log file
        import os
        log_dir = os.path.dirname(log_path)
        observer.schedule(tailer, path=log_dir, recursive=False)
        print(f"[collector] Watching {log_path}")
    observer.start()
    print("[collector] Log collector started.")
    return observer

# Quick test — run this file directly to see events
if __name__ == "__main__":
    obs = start_collector()
    print("[collector] Waiting for log events (try: sudo ssh localhost)...")
    try:
        while True:
            if not event_queue.empty():
                print(event_queue.get())
    except KeyboardInterrupt:
        obs.stop()
    obs.join()
