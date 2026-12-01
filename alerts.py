def alert(vector, result): 
    """ 
    Alert function called by detector.py when an anomaly is found. 
    Currently logs to terminal only. 
    Telegram and email can be added here in future. 
    """ 
    ts    = vector.get("timestamp", "")[:19] 
    score = result["anomaly_score"] 
 
    print("[alerts] ─────────────────────────────────────") 
    print("[alerts] ANOMALY DETECTED") 
    print(f"[alerts] Time       : {ts}") 
    print(f"[alerts] Score      : {score:+.4f}") 
    print(f"[alerts] Failed SSH : {int(vector.get('failed_ssh', 0))}") 
    print(f"[alerts] Sudo cmds  : {int(vector.get('sudo_count', 0))}") 
    print(f"[alerts] New ports  : {int(vector.get('new_open_ports', 0))}") 
    print(f"[alerts] CPU max    : {vector.get('cpu_max', 0):.1f}%") 
    print(f"[alerts] Events     : {int(vector.get('total_events', 0))}") 
    print("[alerts] ─────────────────────────────────────")                                                           