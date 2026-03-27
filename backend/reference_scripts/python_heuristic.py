# A Simple Heuristics to quickly figure out what sort of log file are we dealing about. This would happen very quickly adding little to no latency 

import os
import sys
import json
import csv
import re

def sniff_log_format(sample_lines):
    """
    Analyzes a list of sample log lines to determine their format.
    Returns: 'JSON', 'XML', 'CSV', 'KVP', 'UNSTRUCTURED', or 'UNKNOWN'
    """
    lines = [line.strip() for line in sample_lines if line.strip()]
    if not lines:
        return 'UNKNOWN'

    # 1. JSON / JSONL Check
    json_valid = sum(1 for line in lines if _is_valid_json(line))
    if json_valid / len(lines) >= 0.8:
        return 'JSON'

    # 2. XML Check
    if any(line.startswith('<?xml') or '<Event' in line or '<syslog' in line for line in lines):
        return 'XML'

    # 3. CSV Check
    try:
        sample_text = '\n'.join(lines)
        if csv.Sniffer().sniff(sample_text).delimiter in [',', '\t', '|']:
            return 'CSV'
    except csv.Error:
        pass

    # 4. KVP Check
    # Matches key=value, key="value", key='value', ignoring trailing commas
    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    kvp_valid = 0
    for line in lines:
        if len(kvp_pattern.findall(line)) >= 3:
            kvp_valid += 1
            
    if kvp_valid / len(lines) >= 0.8:
        return 'KVP'

    # 5. Fallback
    return 'UNSTRUCTURED'

def _is_valid_json(line):
    try:
        json.loads(line)
        return True
    except json.JSONDecodeError:
        return False

def main():
    file_path = input("Enter the path to the log file: ").strip()
    
    # Strip surrounding quotes if the user dragged and dropped the file into the terminal
    if file_path.startswith(('"', "'")) and file_path.endswith(('"', "'")):
        file_path = file_path[1:-1]

    if not os.path.exists(file_path):
        print(f"Error: File '{file_path}' not found.")
        sys.exit(1)
        
    if not os.path.isfile(file_path):
        print(f"Error: '{file_path}' is not a valid file.")
        sys.exit(1)

    # Read a sample of lines (50 is usually enough to establish a pattern)
    sample_size = 50
    sample_lines = []
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for _ in range(sample_size):
                line = f.readline()
                if not line:
                    break # EOF reached before 50 lines
                sample_lines.append(line)
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)

    if not sample_lines:
        print("The file is empty.")
        sys.exit(0)

    detected_format = sniff_log_format(sample_lines)
    
    print("-" * 40)
    print(f"Target: {file_path}")
    print(f"Detected Format: {detected_format}")
    print("-" * 40)

if __name__ == "__main__":
    main()