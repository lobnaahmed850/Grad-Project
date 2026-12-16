import csv, json, sys  
from pathlib import Path  
  
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  
  
from src.streaming import replay_capture, FlowConfig  
from src.feature_contract import PORTABLE_FEATURES  
  
ROOT = Path.home() / "Grad-Project"   # pcap paths are relative to repo root  
CONFIG = FlowConfig(idle_seconds=1.0, active_seconds=8.0, rate_window_seconds=1.0)  
  
manifest = json.load(open(sys.argv[1]))  
out = open(sys.argv[2], "w", newline="")  
w = csv.writer(out)  
w.writerow(["session_id", "role", "scenario", "label"] + list(PORTABLE_FEATURES))  
  
for s in manifest["sessions"]:  
    df = replay_capture(str(ROOT / s["pcap"]), CONFIG)  
    for _, row in df.iterrows():  
        w.writerow([s["session_id"], s["role"], s["scenario"], s["label"]]  
                   + [row[name] for name in PORTABLE_FEATURES])  
    print(s["session_id"], len(df), "flows", flush=True)  
