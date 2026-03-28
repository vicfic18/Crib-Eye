# Save this as test_injection.py in the backend folder
import pandas as pd
from services.feature_extraction import extract_tsfresh_features

# Simulate a "Burst" of activity (e.g., Brute Force)
malicious_data = pd.DataFrame([
    {"id": "hacker_win__W0", "time": 0, "event_count": 1, "unique_actions": 1, "write_ratio": 0},
    {"id": "hacker_win__W0", "time": 1, "event_count": 50, "unique_actions": 1, "write_ratio": 0}, # THE SPIKE
    {"id": "hacker_win__W0", "time": 2, "event_count": 1, "unique_actions": 1, "write_ratio": 0},
    {"id": "hacker_win__W0", "time": 3, "event_count": 1, "unique_actions": 1, "write_ratio": 0},
    {"id": "hacker_win__W0", "time": 4, "event_count": 1, "unique_actions": 1, "write_ratio": 0},
])

features = extract_tsfresh_features(malicious_data)
print(features.columns.tolist()) 
# You will see things like 'event_count__variance'. 
# That is useless for PyOD. It needs 'event_count__max' or 'unique_actions__sum'.