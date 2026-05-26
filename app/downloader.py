import os
import sys
import requests
import pandas as pd

DATASET_URL = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/Tuesday-WorkingHours.pcap_ISCX.csv"
OUTPUT_FILE = "ssh_patator_dataset.csv"

def download_and_filter():
    print(f"[*] Initiating high-fidelity streaming from: {DATASET_URL}")
    print("[*] Filtering for 'SSH-Patator' and 'BENIGN' records to construct benchmark dataset...")

    try:
        response = requests.get(DATASET_URL, stream=True)
        response.raise_for_status()
    except Exception as e:
        print(f"[-] Network connection failed: {e}")
        print("[-] Please ensure internet access is available to fetch the CICIDS2017 benchmark dataset.")
        sys.exit(1)

    headers = None
    benign_count = 0
    attack_count = 0
    
    # Target 10,000 Benign and all SSH-Patator (approx 5,800) records
    max_benign = 10000
    
    filtered_rows = []

    # Stream line by line to keep memory and network footprint low
    lines_iterator = response.iter_lines(decode_unicode=True)
    
    # Retrieve header
    try:
        headers_line = next(lines_iterator)
        headers = [h.strip() for h in headers_line.split(",")]
        # Identify the Label column index
        # CICIDS2017 headers typically contain 'Label' or ' Label'
        label_col_idx = -1
        for idx, h in enumerate(headers):
            if "Label" in h:
                label_col_idx = idx
                break
        
        if label_col_idx == -1:
            print("[-] Critical Error: 'Label' column not found in dataset headers.")
            sys.exit(1)
        
        print(f"[+] Found headers. 'Label' column detected at index {label_col_idx}.")
    except StopIteration:
        print("[-] Empty file streamed.")
        sys.exit(1)

    # Process records
    count = 0
    for line in lines_iterator:
        if not line:
            continue
        
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < len(headers):
            continue
            
        label = parts[label_col_idx]
        
        # In Tuesday working hours:
        # Attacks are 'SSH-Patator' and 'FTP-Patator'
        if "SSH-Patator" in label:
            filtered_rows.append(parts)
            attack_count += 1
        elif "BENIGN" in label and benign_count < max_benign:
            filtered_rows.append(parts)
            benign_count += 1
            
        count += 1
        if count % 50000 == 0:
            print(f"[*] Processed {count} source rows... Labeled Benign: {benign_count}, Labeled SSH-Patator: {attack_count}")

    print(f"[+] Streaming completed. Labeled Benign: {benign_count}, Labeled SSH-Patator: {attack_count}")
    
    # Save the filtered rows to a clean local CSV
    df = pd.DataFrame(filtered_rows, columns=headers)
    df.to_csv(OUTPUT_FILE, index=False)
    print(f"[+] Labeled benchmark dataset successfully saved as: {OUTPUT_FILE} ({len(df)} total rows)")

if __name__ == "__main__":
    download_and_filter()
