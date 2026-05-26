import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

DATASET_PATH = "ssh_patator_dataset.csv"
MODEL_PATH = "sentinel_model.pkl"

def train_production_model():
    print(f"[*] Loading cached benchmark dataset: {DATASET_PATH}")
    try:
        df = pd.read_csv(DATASET_PATH)
    except Exception as e:
        print(f"[-] Failed to load dataset: {e}. Please run app.data_processor first.")
        return

    # Standardize column headers
    df.columns = df.columns.str.strip()

    print("[*] Processing columns and mapping proxy network features...")
    # failed_attempts_proxy -> Fwd Packets/s
    # successful_logins_proxy -> Flow Duration (scaled to seconds)
    # invalid_user_attempts_proxy -> RST Flag Count
    # attack_span_seconds_proxy -> Flow Duration / 1e6
    # username_diversity_ratio_proxy -> RST Flag Count / (Total Fwd Packets + 1e-5)
    
    failed_attempts_proxy = df['Fwd Packets/s'].values
    successful_logins_proxy = df['Flow Duration'].values / 1e6
    invalid_user_attempts_proxy = df['RST Flag Count'].values
    attack_span_seconds_proxy = df['Flow Duration'].values / 1e6
    
    total_fwd_pkts = df['Total Fwd Packets'].values if 'Total Fwd Packets' in df.columns else df['Fwd Packets/s'].values * 1.0
    username_diversity_ratio_proxy = df['RST Flag Count'].values / (total_fwd_pkts + 1e-5)
    
    X = np.column_stack([
        failed_attempts_proxy,
        successful_logins_proxy,
        invalid_user_attempts_proxy,
        attack_span_seconds_proxy,
        username_diversity_ratio_proxy
    ])

    print(f"[*] Fitting production unsupervised Isolation Forest on {len(X)} flow records...")
    model = IsolationForest(contamination=0.2, random_state=42)
    model.fit(X)

    # Save serialized model binary to local workspace
    joblib.dump(model, MODEL_PATH)
    print(f"[+] Production model successfully trained and serialized to: {MODEL_PATH}")

if __name__ == "__main__":
    train_production_model()
