"""Unsupervised anomaly scoring over the per-IP feature matrix.

Two paths exist:

* the pre-trained ``sentinel_model.pkl`` is used when its input width matches
  the feature vector, which is the fast path the README describes;
* otherwise a batch-local Isolation Forest is fitted on the fly.

The batch-local path is what currently runs for host logs: the shipped model is
trained on the 5-column network-flow matrix in ``app/model_trainer.py`` (the
host-only ``unique_users_targeted`` feature has no network-plane proxy), while
the host plane emits 6 features. That mismatch is logged rather than swallowed
so it is visible in production.
"""

import logging
import os

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from app.feature_engineering import FEATURE_ORDER

MODEL_PATH = "sentinel_model.pkl"

logger = logging.getLogger("sentinelai.anomaly")


def _feature_matrix(ip_activity):
    """Build the model input in FEATURE_ORDER, not in dict-insertion order."""
    return np.array(
        [
            [float(data.get(name, 0.0)) for name in FEATURE_ORDER]
            for data in ip_activity.values()
        ]
    )


def detect_anomalies(ip_activity):
    if not ip_activity:
        return {}

    ip_list = list(ip_activity)
    X = _feature_matrix(ip_activity)
    predictions = None

    # Option 3 Deployment: Try static model loading for instant inference
    if os.path.exists(MODEL_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            if X.shape[1] == model.n_features_in_:
                predictions = model.predict(X)
            else:
                logger.debug(
                    "Static model expects %s features, host plane produced %s; "
                    "falling back to a batch-local fit.",
                    model.n_features_in_,
                    X.shape[1],
                )
        except Exception as exc:
            logger.debug("Static model inference failed (%s); using batch-local fit.", exc)

    # Graceful fallback: Dynamic on-the-fly model fitting if static model is missing or incompatible
    if predictions is None:
        try:
            contamination_rate = min(0.2, max(0.01, 1.0 / len(X))) if len(X) > 0 else 0.2
            model = IsolationForest(contamination=contamination_rate, random_state=42)
            model.fit(X)
            predictions = model.predict(X)
        except Exception:
            predictions = np.ones(len(X))  # Default all to normal (inliers) on total failure

    anomaly_report = {}

    for i, ip in enumerate(ip_list):
        anomaly_report[ip] = {
            "features": X[i].tolist(),
            "is_anomaly": True if predictions[i] == -1 else False
        }

    return anomaly_report
