import requests
import time
import os

# CONFIG: Change this path to test different files from your find list
TARGET_FILE = "../logs_corpus/unstructured/endpoint/datasets/attack_techniques/T1552.001/password_in_username/linux_secure.log"

def run_ingest():
    if not os.path.exists(TARGET_FILE):
        print(f"Error: {TARGET_FILE} not found.")
        return

    with open(TARGET_FILE, 'r') as f:
        lines = f.readlines()

    print(f"🚀 Starting mass ingest of {len(lines)} logs...")
    
    for i, line in enumerate(lines):
        if not line.strip(): continue
        
        # Send to your backend
        try:
            response = requests.post("http://127.0.0.1:8000/ingest", json={"raw_log": line})
            print(f"[{i}] Status: {response.status_code} | Log: {line[:50]}...")
        except Exception as e:
            print(f"Error on line {i}: {e}")
            
        # 120B models are heavy. Wait 2 seconds between logs to prevent OOM/Crash
        time.sleep(2)

if __name__ == "__main__":
    run_ingest()