"""End-to-end tests over the FastAPI surface, against the committed benchmark
log and a throwaway SQLite database."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.api as api
from app.database import Base, engine

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_LOG = REPO_ROOT / "auth_benchmark.log"

# Ground truth for the IPs in auth_benchmark.log.
ATTACKERS = {"192.168.1.150", "192.168.1.200", "192.168.1.250", "192.168.1.80"}
BENIGN = {"192.168.1.10", "192.168.1.20", "192.168.1.50"}


@pytest.fixture
def client(monkeypatch):
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(api, "LOG_PATH", str(BENCHMARK_LOG))
    with TestClient(api.app) as test_client:
        yield test_client


def test_root_reports_the_service(client):
    body = client.get("/").json()
    assert body["status"] == "running"
    assert body["service"] == "SentinelAI"


def test_health_is_ok(client):
    assert client.get("/health").json()["status"] == "healthy"


def test_analyze_scores_every_ip_in_the_benchmark_log(client):
    body = client.get("/analyze").json()

    assert body["total_ips_analyzed"] == 7
    scored = {row["ip"]: row for row in body["analysis"]}
    assert set(scored) == ATTACKERS | BENIGN

    for ip in ATTACKERS:
        assert scored[ip]["risk_level"] == "HIGH", ip
        assert scored[ip]["defense_actions"], ip
    for ip in BENIGN:
        assert scored[ip]["risk_level"] == "LOW", ip


def test_analyze_persists_threats_and_is_idempotent(client):
    client.get("/analyze")
    first = client.get("/threats").json()
    client.get("/analyze")
    second = client.get("/threats").json()

    assert len(first) == 7
    assert sorted(t["ip"] for t in first) == sorted(t["ip"] for t in second)


def test_single_threat_lookup(client):
    client.get("/analyze")
    body = client.get("/threats/192.168.1.150").json()
    assert body["risk_level"] == "HIGH"
    assert body["failed_attempts"] == 40


def test_unknown_ip_returns_404(client):
    assert client.get("/threats/203.0.113.99").status_code == 404


def test_dashboard_summary_counts_levels(client):
    client.get("/analyze")
    body = client.get("/dashboard-summary").json()

    assert body["total_ips"] == 7
    assert body["high_risk"] == len(ATTACKERS)
    assert body["low_risk"] == len(BENIGN)
    assert body["medium_risk"] == 0


def test_missing_log_file_returns_500(client, monkeypatch):
    monkeypatch.setattr(api, "LOG_PATH", str(REPO_ROOT / "does-not-exist.log"))
    response = client.get("/analyze")
    assert response.status_code == 500
    assert "Log file not found" in response.json()["detail"]


def test_log_without_recognisable_events_returns_400(client, monkeypatch, tmp_path):
    empty_log = tmp_path / "auth.log"
    empty_log.write_text("nothing useful here\n", encoding="utf-8")
    monkeypatch.setattr(api, "LOG_PATH", str(empty_log))

    assert client.get("/analyze").status_code == 400
