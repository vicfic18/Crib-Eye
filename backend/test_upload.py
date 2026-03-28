import requests

def test_file(filepath):
    print(f"\n--- Testing {filepath} ---")
    with open(filepath, 'rb') as f:
        try:
            response = requests.post(
                'http://127.0.0.1:8000/api/ingest',
                files={'file': f},
                stream=True
            )
            for line in response.iter_lines():
                if line:
                    print(line.decode('utf-8'))
        except requests.exceptions.ConnectionError:
            print("Connection error: backend server is likely not running.")

if __name__ == "__main__":
    test_file("../assignment_corpus/ps-1 final/alerts.csv.xlsx")
    test_file("../assignment_corpus/ps-1 final/se1.json")
    test_file("../assignment_corpus/ps-1 final/sp3.json")
