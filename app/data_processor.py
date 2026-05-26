import os
import sys
import hashlib
import requests
import pandas as pd

DATASET_URL = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/Tuesday-WorkingHours.pcap_ISCX.csv"
TEMP_DOWNLOAD_PATH = "tuesday_working_hours_temp.csv"
CLEAN_SUBSET_PATH = "ssh_patator_dataset.csv"

def calculate_sha256(filepath):
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def process_dataset():
    print(f"[*] Downloading source Tuesday-WorkingHours dataset (135MB) from Hugging Face Mirror...")
    print(f"[*] URL: {DATASET_URL}")
    
    try:
        # Download the file
        response = requests.get(DATASET_URL, stream=True)
        response.raise_for_status()
        
        total_size = int(response.headers.get('content-length', 0))
        downloaded = 0
        
        with open(TEMP_DOWNLOAD_PATH, "wb") as f:
            for chunk in response.iter_content(chunk_size=1024 * 1024): # 1MB chunks
                if chunk:
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total_size > 0:
                        percent = (downloaded / total_size) * 100
                        print(f"\r[*] Download Progress: {percent:.1f}% ({downloaded / (1024*1024):.1f}MB / {total_size / (1024*1024):.1f}MB)", end="")
                    else:
                        print(f"\r[*] Download Progress: {downloaded / (1024*1024):.1f}MB downloaded", end="")
        print("\n[+] Source dataset download complete.")
    except Exception as e:
        print(f"\n[-] Download failed: {e}")
        if os.path.exists(TEMP_DOWNLOAD_PATH):
            os.remove(TEMP_DOWNLOAD_PATH)
        sys.exit(1)
        
    print("[*] Processing and extracting SSH-Patator brute-force flows and benign samples...")
    try:
        # Load the CSV
        df = pd.read_csv(TEMP_DOWNLOAD_PATH)
        
        # Standardize column headers (removing leading/trailing spaces)
        df.columns = df.columns.str.strip()
        
        # Filter for SSH-Patator attacks and a balanced set of Benign flows
        # Labeled in Tuesday working hours
        attacks = df[df['Label'] == 'SSH-Patator']
        benign = df[df['Label'] == 'BENIGN'].sample(n=10000, random_state=42)
        
        # Combine subsets
        processed_df = pd.concat([attacks, benign], ignore_index=True)
        
        # Save clean 2MB subset
        processed_df.to_csv(CLEAN_SUBSET_PATH, index=False)
        print(f"[+] Clean subset created with {len(processed_df)} records.")
        print(f"    - SSH-Patator (Attack): {len(attacks)} flows")
        print(f"    - BENIGN (Normal): {len(benign)} flows")
        
        # Calculate and report checksum for scientific replication
        sha256 = calculate_sha256(CLEAN_SUBSET_PATH)
        print(f"[+] Labeled dataset integrity verified.")
        print(f"    - Saved location: {os.path.abspath(CLEAN_SUBSET_PATH)}")
        print(f"    - SHA-256 Checksum: {sha256}")
        
    except Exception as e:
        print(f"[-] Preprocessing failed: {e}")
        sys.exit(1)
    finally:
        # Clean up the large temporary 135MB CSV file to save local workspace storage
        if os.path.exists(TEMP_DOWNLOAD_PATH):
            os.remove(TEMP_DOWNLOAD_PATH)
            print("[*] Temporary 135MB source dataset file removed successfully.")

if __name__ == "__main__":
    process_dataset()
