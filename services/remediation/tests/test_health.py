from fastapi.testclient import TestClient

from app.config import Settings
from app.main import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"data": {"status": "ok", "service": "remediation"}}


def test_ready():
    r = client.get("/health/ready")
    assert r.status_code == 200
    assert r.json()["data"]["status"] == "ready"


def test_not_found_uses_error_format():
    r = client.get("/missing")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


def test_settings_env_override(monkeypatch):
    monkeypatch.setenv("REMEDIATION_LOG_LEVEL", "DEBUG")
    assert Settings().log_level == "DEBUG"
