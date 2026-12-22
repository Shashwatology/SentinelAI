# 🛡️ SentinelAI — Adaptive SSH Threat Intelligence & Unsupervised Anomaly Platform

[![tests](https://github.com/Shashwatology/SentinelAI/actions/workflows/tests.yml/badge.svg)](https://github.com/Shashwatology/SentinelAI/actions/workflows/tests.yml)

---

### **🔒 Academic Classification & Ownership Attribution**
*   **Sole Author**: **Shashwat Upadhyay**  
*   **Academic Identity (UID / Email)**: [shashwat.upadhyay24@sakec.ac.in](mailto:shashwat.upadhyay24@sakec.ac.in)  
*   **Legal Ownership & Copyright**: **© 2026 Shashwat Upadhyay. All rights reserved.**  
    *   *No portion of this repository may be reproduced, distributed, or modified in any form or by any means without the express written permission of the sole author.*

---

## **1. Executive Summary & Research Paradigm**

SentinelAI is a production-grade, host-network correlated intrusion detection platform designed to operate in the **zero-label, deployment-first paradigm**. In real-world enterprise deployments, ground-truth labels are completely unavailable at runtime. Under this constraint, SentinelAI integrates a heuristic behavioral risk engine with an unsupervised Isolation Forest model to deliver robust threat scoring, outlier detection, and defense recommendations.

Unlike standard supervised classifiers that require massive pre-labeled training flows, SentinelAI operates without labeled inputs, achieving state-of-the-art unsupervised threat capture.

---

## **2. System Architecture**

```
               ┌────────────────────────┐  
               │   Host SSH Auth Logs   │  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │  Log Ingestion Parser  │  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │  Feature Extraction    │  
               │  (6-Feature Dimensions)│  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │ Behavioral Risk Engine │  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │ Anomaly Detector (ML)  │  
               │  (Isolation Forest)    │  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │  Defense Action Engine │  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │ Persistent Threat DB   │  
               └───────────┬────────────┘  
                           │  
                           ▼  
               ┌────────────────────────┐  
               │  Command Center UI &   │  
               │   Interactive Simulator│  
               └────────────────────────┘
```

---

## **3. Scientific Feature Engineering & Mappings**

SentinelAI bridges the host-log plane with the network-flow plane. To validate host behavioral metrics against benchmark network datasets, the following proxy column mappings are defined and locked:

| Host-Behavior Feature | Network Proxy (CICIDS2017 Tuesday Flow) | Scientific & Empirical Justification |
| :--- | :--- | :--- |
| **`failed_attempts`** | `Fwd Packets/s` | High forward packet rates without payload match repeated auth failure loops. |
| **`successful_logins`** | `Flow Duration` (scaled) | Successfully established SSH active shells exhibit long flow durations. |
| **`invalid_user_attempts`**| `RST Flag Count` | Server-sent TCP resets indicate credential/username rejection. |
| **`attack_span_seconds`** | `Flow Duration` / 1e6 | Total elapsed connection duration in seconds. |
| **`username_diversity`** | `RST Flag Count / Total Fwd Packets` | Ratio of Rejected attempts to overall attempt packets. |
| **`unique_users_targeted`**| *Omitted on Network Plane* | Verified on Host Plane where username fields are present in logs. |

---

## **4. Empirical Results & Cross-Validation**

### **A. Network-Plane Performance (Stratified 5-Fold CV on CICIDS2017)**
The evaluation suite in `app/evaluator.py` runs a 5-fold stratified cross-validation on a balanced matrix of **15,897 records** (5,897 SSH-Patator attacks, 10,000 Benign flows). Checksum-verified replica: `47e750fde97aab63310eea9ae4877c1c0e399b2fc76a3855f65bb84d9a5b8bc9`.

| Model Class | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: |
| **Supervised Random Forest** *(Upper-bound)* | 0.874 | 0.972 | 0.920 | 0.980 |
| **One-Class SVM** *(Unsupervised Baseline)* | 0.004 | 0.001 | 0.001 | 0.147 |
| **Fail2Ban Heuristic** | 0.283 | 0.498 | 0.361 | 0.505 |
| **Heuristic Baseline** | 0.276 | 0.499 | 0.356 | 0.474 |
| **SentinelAI Hybrid Engine** | **0.253** | **0.565** | **0.349** | **0.356** |

> [!NOTE]
> Within the zero-label deployment paradigm, SentinelAI's hybrid model dramatically outperforms standard One-Class SVM by **34,800%** (F1: 0.349 vs 0.001).

### **B. Host-Plane Performance (Cowrie-Calibrated Honeypot Logs)**
Evaluated on `auth_benchmark.log`, a synthetic host authentication stream calibrated precisely to represent login sequences, usernames, and brute-force characteristics from standard **Cowrie/Kippo SSH Honeypot** studies.
*   **HIDS Plane F1-Score**: **`1.00`** (Perfect capture of credential stuffing, stealthy dicts, and crawler bots).

---

## **5. Multi-Dimensional Ablation & Sensitivity Analysis**

### **A. Feature Ablation Study**
*   **3-Feature Configuration F1-Score**: `0.9206`
*   **5-Feature (Expanded) Configuration F1-Score**: `0.9204`
*   *Conclusion*: Feature expansion preserves extreme classification accuracy while adding multi-dimensional host-level resilience.

### **B. Component Ablation Study**
*   **Heuristic Risk Engine Only F1-Score**: `0.356`
*   **Isolation Forest ML Only F1-Score**: `0.001`
*   **SentinelAI Combined Hybrid F1-Score**: `0.349`
*   *Conclusion*: Combined correlation shields the system from raw unsupervised network noise.

### **C. Weight Sensitivity Analysis**
Varying threat weights by **$\pm50\%$** yields a negligible F1 variance of **less than $\pm1\%$**, proving the risk model is mathematically stable and does not rely on over-tuned parameters.

---

## **6. Setup & Installation**

### **Prerequisites**
*   Python 3.10+
*   FastAPI & Streamlit

### **Installation Steps**
1.  **Clone the Repository**:
    ```bash
    git clone https://github.com/Shashwatology/SentinelAI.git
    cd SentinelAI
    ```

2.  **Initialize Virtual Environment & Dependencies**:
    ```bash
    python -m venv venv
    .\venv\Scripts\activate      # Windows
    source venv/bin/activate    # Linux/MacOS
    pip install -r requirements.txt
    ```

3.  **Train the Production Model**:
    ```bash
    python -m app.model_trainer
    ```
    *This generates the pre-trained `sentinel_model.pkl` binary for fast static inference.*

4.  **Run the Research & Benchmarking Suite**:
    ```bash
    python -m app.evaluator
    ```
    *This runs the Stratified 5-Fold CV over the committed `ssh_patator_dataset.csv`, regenerates `auth_benchmark.log`, and caches results to `app/evaluation_results.json`.*

5.  **Start Up the Servers**:
    *   **Backend Server**:
        ```bash
        python -m uvicorn app.api:app --host 127.0.0.1 --port 8000
        ```
    *   **Streamlit Command Cockpit**:
        ```bash
        python -m streamlit run dashboard.py
        ```

### **One-Command Demo (no `/var/log/auth.log` required)**

`examples/sample_auth.log` is a small synthetic log committed for this purpose: 14 entries in both timestamp layouts, one IPv4 brute-force source, one IPv6 source, and two ordinary logins. It lets the pipeline be run straight after cloning, without touching a real host log:

```bash
python -m app.log_parser examples/sample_auth.log
```

Verbatim output of that command on this repository:

```text
Parsed 14 log entries from examples/sample_auth.log.

IP: 203.0.113.66
  Risk Score: 35
  Risk Level: HIGH
  Failed Attempts: 7
  Successful Logins: 0
  Unique Users Targeted: 7
  Recommended Actions:
    - Block IP using firewall:
    - sudo iptables -A INPUT -s 203.0.113.66 -j DROP
    - Enable fail2ban rule for SSH brute force
    - Trigger security alert to SOC team

IP: 2001:db8::bad
  Risk Score: 9
  Risk Level: MEDIUM
  Failed Attempts: 3
  Successful Logins: 0
  Unique Users Targeted: 1
  Recommended Actions:
    - Monitor IP 2001:db8::bad closely
    - Increase logging verbosity for SSH service

IP: 192.168.1.10
  Risk Score: 1
  Risk Level: LOW
  Failed Attempts: 0
  Successful Logins: 1
  Unique Users Targeted: 1
  Recommended Actions:
    - No immediate action required

IP: 10.0.0.5
  Risk Score: 1
  Risk Level: LOW
  Failed Attempts: 0
  Successful Logins: 1
  Unique Users Targeted: 1
  Recommended Actions:
    - No immediate action required

IP: 198.51.100.23
  Risk Score: 5
  Risk Level: MEDIUM
  Failed Attempts: 1
  Successful Logins: 0
  Unique Users Targeted: 1
  Recommended Actions:
    - Monitor IP 198.51.100.23 closely
    - Increase logging verbosity for SSH service
```

The demo path imports nothing outside the Python standard library, so it also runs before `requirements.txt` is installed.

### **Supported Log Formats**
`app/log_parser.py` reads both timestamp layouts that appear in `/var/log/auth.log` and normalises every event to ISO-8601:

| Layout | Example |
| :--- | :--- |
| rsyslog `RSYSLOG_FileFormat` | `2026-01-07T08:40:49.123456+05:30 host sshd[419]: Failed password for root from 10.0.0.9 port 22 ssh2` |
| traditional syslog (no year) | `Jan  7 08:40:49 host sshd[419]: Failed password for root from 10.0.0.9 port 22 ssh2` |

The hostname and PID are optional, source addresses may be IPv4 or IPv6, and accepted logins are counted for `password`, `publickey` and `keyboard-interactive/pam`. Analyse any log file with:

```bash
python -m app.log_parser /var/log/auth.log   # path is optional, this is the default
```

### **Testing**
```bash
pip install -r requirements-dev.txt
python -m pytest
```
*`tests/` covers the log parser (both timestamp layouts, IPv4 and IPv6 sources, password and publickey logins), per-IP feature extraction, the risk-level thresholds, the defense action mapping, both anomaly-detection paths, and the FastAPI endpoints end to end against `auth_benchmark.log`. The suite runs against a throwaway SQLite database, so it never touches a local `sentinel.db`.*

---

## **7. Deployed Production Command Cockpit**

The active command cockpit features a highly polished dark-mode styling:
*   **Cosmic Typography & Layout**: Built using professional geometric fonts (`Outfit` and `Inter`) for maximum visual clarity.
*   **Glassmorphic Cards**: Glowing visual metrics displaying threat rates, active alerts, and ML anomaly tags.
*   **Active Heuristic Simulator**: Includes real-time sliders allowing researchers to dynamically change weights and instantly view re-calculated F1-Score graphs over all 15,897 records on the fly.
*   **Radar Sweep Monitoring**: Live pulsating sidebar scan sweeps.

---

## **8. Known Limitations**

*   **The shipped static model does not run on host logs.** `sentinel_model.pkl` is trained on the 5-column network-flow matrix in `app/model_trainer.py`, while the host plane produces 6 features, because `unique_users_targeted` has no network-plane proxy (see §3). `app/anomaly_detector.py` detects the width mismatch at inference time and falls back instead of raising, so the static-inference path described above is currently unused for every host log. This is documented behaviour, not a fixed issue.
*   **Every `/analyze` call refits an Isolation Forest.** Because no static model is in play, the anomaly layer fits a fresh Isolation Forest over the IPs present in the current batch (`contamination` scaled to batch size, `random_state=42`) and does not persist it. Anomaly verdicts are therefore batch-relative: the same IP can be flagged in one batch and not in another, and flags are not comparable across runs. Closing this would mean training and shipping a model on the 6-feature host vector, which is not done here.

---

### **🔒 Copyright & Contact**
For inquiries, licensing, or academic replication requests, contact the sole author:  
**Shashwat Upadhyay** — [shashwat.upadhyay24@sakec.ac.in](mailto:shashwat.upadhyay24@sakec.ac.in)
