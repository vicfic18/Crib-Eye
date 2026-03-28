import json
import requests
import random
import io
from datetime import datetime, timedelta

SEED_FILE = "../../logs_corpus/structured/cloud/datasets/attack_techniques/T1526/kubernetes_kube_hunter/kubernetes_kube_hunter.json"

def generate_bulk_upload():
    # 1. Load the seed
    with open(SEED_FILE, 'r') as f:
        seed_data = json.load(f)
    
    logs = seed_data if isinstance(seed_data, list) else [seed_data]
    
    # 2. Build 200 logs in memory
    all_logs = []
    print(f"🚀 Preparing 200 logs for bulk upload...")
    
    for i in range(200):
        base_log = random.choice(logs).copy()
        
        # Randomize users for Anomaly Detection
        if i % 10 == 0:
            base_log["user_name"] = "root"
            base_log["src_ip"] = "1.1.1.1"
        else:
            base_log["user_name"] = f"user_{random.randint(1, 5)}"
            base_log["src_ip"] = f"192.168.1.{random.randint(10, 50)}"

        all_logs.append(base_log)

    # 3. Convert list to a JSON string (simulating a .json file)
    file_content = json.dumps(all_logs)
    
    # 4. Upload to the endpoint as a FILE
    # Your backend route is @router.post("") with prefix /ingest, so URL is /ingest
    url = "http://127.0.0.1:8000/ingest"
    
    # We use the 'files' parameter to trigger multipart/form-data
    files = {
        'file': ('bulk_test.json', io.StringIO(file_content), 'application/json')
    }

    print(f"📤 Uploading virtual file to {url}...")
    try:
        # Note: We use stream=True because your backend returns a StreamingResponse (SSE)
        response = requests.post(url, files=files, stream=True)
        
        # Read the stream of updates from your backend
        for line in response.iter_lines():
            if line:
                decoded_line = line.decode('utf-8')
                print(f"Backend: {decoded_line}")
                
    except Exception as e:
        print(f"Error during upload: {e}")

if __name__ == "__main__":
    generate_bulk_upload()