import os
import sys
import io
import pandas as pd
from datetime import datetime

# Correct imports for your folder structure
from cyber_threat_system.data_manager import ThreatDataManager
from cyber_threat_system.models import SecurityLog

# TODO: Import your actual CLI dashboard launcher here
# Example: from cyber_threat_system.dashboard import run_dashboard

def load_kaggle_dataset(file_path: str, manager: ThreatDataManager, limit: int = None):
    """Reads the Kaggle CSV and ingests it into the SIEM manager."""
    print(f"[*] Loading real-world dataset from: {file_path}...")
    
    if not os.path.exists(file_path):
        print(f"[!] ERROR: Dataset not found at {file_path}")
        return

    df = pd.read_csv(file_path)
    if limit is not None:
        df = df.head(limit)
        
    logs_to_batch = []

    for _, row in df.iterrows():
        try:
            # Map raw dataset severity/actions to your 4 strict categories
            raw_activity = str(row.get('Activity_Type', '')).upper()
            raw_severity = str(row.get('Severity_Level', '')).upper()
            
            if "LOGIN" in raw_activity and raw_severity in ["HIGH", "CRITICAL"]:
                event_cat = "LOGIN_FAIL"
            elif "LOGIN" in raw_activity:
                event_cat = "LOGIN_SUCCESS"
            elif "MALWARE" in raw_activity or "VIRUS" in raw_activity:
                event_cat = "MALWARE_SPOTTED"
            else:
                event_cat = "TRAFFIC_ANOMALY"

            # Assign risk score (0.0 - 10.0) based on severity
            severity_scores = {"LOW": 2.5, "MEDIUM": 5.5, "HIGH": 8.0, "CRITICAL": 9.8}
            risk = severity_scores.get(raw_severity, 4.5)

            log_entry = SecurityLog(
                timestamp=pd.to_datetime(row['Timestamp']),
                source_ip=str(row['IP_Address']),
                event_type=event_cat,
                user_id=str(row['User_ID']),
                destination_port=int(row.get('Destination_Port', 80)),
                payload_size_kb=float(row.get('Payload_Size_KB', 15.2)),
                risk_score=risk
            )
            logs_to_batch.append(log_entry)
        except Exception as e:
            continue

    print(f"[+] Data Load Complete! Extracted {len(logs_to_batch)} logs for streaming.")
    return logs_to_batch

if __name__ == "__main__":
    # 1. Initialize your data manager
    manager = ThreatDataManager(max_capacity=10000)
    
    from cyber_threat_system.dashboard import CLIConsoleDashboard
    dashboard = CLIConsoleDashboard(manager=manager)
    
    print("Select Dataset Source:")
    print("  1. Synthetic Baseline Dataset (Internal)")
    print("  2. External Dataset (data/cybercrime_dataset.csv)")
    choice = input("\nEnter choice (1 or 2): ").strip()
    
    if choice == "2":
        num_logs_str = input("How many logs do you want to analyze? (Enter 'all' or a number): ").strip()
        limit = None
        if num_logs_str.lower() != 'all' and num_logs_str.isdigit():
            limit = int(num_logs_str)
            
        logs = load_kaggle_dataset("data/cybercrime_dataset.csv", manager, limit=limit)
        if logs:
            dashboard._stream_pool = logs
            dashboard._external_stream_mode = True
            
        # Skip the synthetic baseline since we loaded the real dataset
        dashboard._load_baseline = lambda: print("  [+] External dataset queued for streaming. Select Option 1 to begin.\n")
    else:
        print("\n[*] Using Internal Synthetic Baseline...")

    # 4. LAUNCH YOUR CLI DASHBOARD
    if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        
    try:
        dashboard.run()
    except KeyboardInterrupt:
        print("\n\n  [!] System interrupted. Exiting gracefully.\n")
        sys.exit(0)