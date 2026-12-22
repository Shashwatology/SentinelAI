"""The anomaly layer silently falls back to a batch-local Isolation Forest when
the shipped model does not fit the host-plane feature vector, so both paths are
covered here."""

import warnings
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

import app.anomaly_detector as anomaly_detector

REPO_ROOT = Path(__file__).resolve().parents[1]
FEATURE_COUNT = 6


def features(failed, success, users, invalid, span, diversity):
    return {
        "failed_attempts": failed,
        "successful_logins": success,
        "unique_users_targeted": users,
        "invalid_user_attempts": invalid,
        "attack_span_seconds": span,
        "username_diversity_ratio": diversity,
    }


BATCH = {
    "192.168.1.10": features(0, 1, 1, 0, 0.0, 0.0),
    "192.168.1.150": features(40, 0, 2, 0, 156.0, 0.05),
    "192.168.1.200": features(15, 0, 15, 15, 28.0, 1.0),
    "192.168.1.250": features(20, 1, 1, 0, 7500.0, 0.05),
}


def test_empty_input_returns_empty_mapping():
    assert anomaly_detector.detect_anomalies({}) == {}


def test_every_ip_gets_a_verdict_and_its_feature_vector():
    report = anomaly_detector.detect_anomalies(BATCH)

    assert set(report) == set(BATCH)
    for ip, verdict in report.items():
        assert isinstance(verdict["is_anomaly"], bool)
        assert len(verdict["features"]) == FEATURE_COUNT


def test_feature_vector_follows_a_fixed_order_not_dict_order():
    # Same numbers, keys declared in a different order: the model must see the
    # same row either way.
    shuffled = {
        "10.0.0.9": dict(reversed(list(features(1, 2, 3, 4, 5.0, 6.0).items())))
    }
    expected = [1, 2, 3, 4, 5.0, 6.0]
    assert anomaly_detector.detect_anomalies(shuffled)["10.0.0.9"]["features"] == expected


def test_inference_is_deterministic():
    first = anomaly_detector.detect_anomalies(BATCH)
    second = anomaly_detector.detect_anomalies(BATCH)
    assert first == second


def test_static_model_is_used_when_its_width_matches(monkeypatch):
    class StubModel:
        n_features_in_ = FEATURE_COUNT

        def predict(self, X):
            return np.full(len(X), -1)

    monkeypatch.setattr(anomaly_detector, "MODEL_PATH", str(REPO_ROOT / "sentinel_model.pkl"))
    monkeypatch.setattr(
        anomaly_detector, "joblib", SimpleNamespace(load=lambda path: StubModel())
    )

    report = anomaly_detector.detect_anomalies(BATCH)

    assert all(verdict["is_anomaly"] for verdict in report.values())


def test_shipped_model_does_not_crash_inference(monkeypatch):
    # sentinel_model.pkl is trained on the 5-column network-flow matrix, while
    # the host plane produces 6 features. Inference must degrade to the
    # batch-local fit instead of raising.
    monkeypatch.setattr(anomaly_detector, "MODEL_PATH", str(REPO_ROOT / "sentinel_model.pkl"))

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        report = anomaly_detector.detect_anomalies(BATCH)

    assert set(report) == set(BATCH)
    assert all(isinstance(v["is_anomaly"], bool) for v in report.values())


def test_shipped_model_width_is_five():
    joblib = pytest.importorskip("joblib")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            model = joblib.load(REPO_ROOT / "sentinel_model.pkl")
        except Exception as exc:  # noqa: BLE001 - the artifact is bound to a sklearn release
            pytest.skip(
                "the installed scikit-learn cannot unpickle the committed "
                f"sentinel_model.pkl ({type(exc).__name__}: {exc})"
            )
    assert model.n_features_in_ == 5
