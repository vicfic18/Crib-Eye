import os
import sys
import json
import csv
import re
import xml.etree.ElementTree as ET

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

# --- Extractors ---

def parse_json(file_path):
    records = []
    with open(file_path, 'r', encoding='utf-8') as f:
        try:
            # Attempt to parse as a single JSON array
            data = json.load(f)
            if isinstance(data, list):
                records = data
            else:
                records.append(data)
        except json.JSONDecodeError:
            # Fallback to JSON Lines (JSONL)
            f.seek(0)
            for line in f:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue # Skip malformed lines
    return records

def parse_csv(file_path):
    records = []
    with open(file_path, 'r', encoding='utf-8') as f:
        try:
            sample = f.read(2048)
            f.seek(0)
            dialect = csv.Sniffer().sniff(sample)
            reader = csv.DictReader(f, dialect=dialect)
            for row in reader:
                records.append(dict(row))
        except csv.Error:
            # Fallback to standard comma if sniffer fails
            f.seek(0)
            reader = csv.DictReader(f)
            for row in reader:
                records.append(dict(row))
    return records

def parse_xml(file_path):
    records = []
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
        # Wrap in a root tag to handle files with multiple top-level XML elements
        wrapped_content = f"<root>{content}</root>"
        try:
            root = ET.fromstring(wrapped_content)
            for event in root:
                record = {}
                # Recursively get all elements within the event
                for elem in event.iter():
                    if elem.text and elem.text.strip():
                        # Strip namespaces
                        tag_name = elem.tag.split('}')[-1]
                        record[tag_name] = elem.text.strip()
                if record:
                    records.append(record)
        except ET.ParseError as e:
            print(f"XML Parsing Error: {e}")
    return records

def parse_kvp(file_path):
    records = []
    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            matches = kvp_pattern.findall(line)
            if matches:
                record = {}
                for key, value in matches:
                    # Strip surrounding quotes
                    if value.startswith(('"', "'")) and value.endswith(('"', "'")):
                        value = value[1:-1]
                    record[key] = value
                records.append(record)
    return records

# --- Main Execution ---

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

    # Route to the appropriate parser
    records = []
    if detected_format == 'JSON':
        records = parse_json(file_path)
    elif detected_format == 'CSV':
        records = parse_csv(file_path)
    elif detected_format == 'XML':
        records = parse_xml(file_path)
    elif detected_format == 'KVP':
        records = parse_kvp(file_path)
    elif detected_format == 'UNSTRUCTURED':
        print("Unstructured format detected. Skipping extraction for now.")
        return
    else:
        print("Unknown format.")
        return

    print(f"Total records extracted: {len(records)}\n")
    
    # Print the first 2 records as an example to verify the extraction
    print("Sample output (first 2 records):")
    for i, record in enumerate(records[:2]):
        print(f"--- Record {i+1} ---")
        print(json.dumps(record, indent=2))

if __name__ == "__main__":
    main()