import os
import joblib
from sklearn.ensemble import IsolationForest
import numpy as np

MODEL_PATH = "sentinel_model.pkl"

def detect_anomalies(ip_activity):
    feature_matrix = []
    ip_list = []

    for ip, data in ip_activity.items():
        # Dynamically extract all numeric/float features from the feature dictionary
        features = []
        for k, v in data.items():
            if isinstance(v, (int, float)):
                features.append(v)
                
        feature_matrix.append(features)
        ip_list.append(ip)

    if not feature_matrix:
        return {}

    X = np.array(feature_matrix)
    predictions = None

    # Option 3 Deployment: Try static model loading for instant inference
    if os.path.exists(MODEL_PATH):
        try:
            # Load pre-trained Isolation Forest model
            model = joblib.load(MODEL_PATH)
            
            # Ensure the number of features in X matches the model expectation
            if X.shape[1] == model.n_features_in_:
                predictions = model.predict(X)
                # print("[+] Static anomaly inference complete using sentinel_model.pkl")
            else:
                # Dynamic fallback if feature count mismatches
                pass
        except Exception as e:
            # print(f"[-] Static model inference failed: {e}. Falling back to dynamic fit.")
            pass

    # Graceful fallback: Dynamic on-the-fly model fitting if static model is missing or incompatible
    if predictions is None:
        try:
            contamination_rate = min(0.2, max(0.01, 1.0 / len(X))) if len(X) > 0 else 0.2
            model = IsolationForest(contamination=contamination_rate, random_state=42)
            model.fit(X)
            predictions = model.predict(X)
            # print("[+] Dynamic anomaly inference complete (fallback fit)")
        except Exception:
            predictions = np.ones(len(X)) # Default all to normal (inliers) on total failure

    anomaly_report = {}

    for i, ip in enumerate(ip_list):
        anomaly_report[ip] = {
            "features": feature_matrix[i],
            "is_anomaly": True if predictions[i] == -1 else False
        }

    return anomaly_report
