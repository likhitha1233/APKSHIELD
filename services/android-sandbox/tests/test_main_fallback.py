"""
Tests the /internal/v1/detonate endpoint's behavior when no device is
reachable - the case every environment without a real Android
device/emulator (including this review sandbox, and most CI runners) will
actually hit. Verifies the honest SandboxStatus.SKIPPED fallback replaced
the original random-number simulation, and that no findings are fabricated.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import device_manager


@pytest.fixture
def client(monkeypatch, tmp_path):
    # No device attached - this is the honest-fallback path.
    monkeypatch.setattr(device_manager, "get_connected_device", lambda: None)
    return TestClient(app)


def test_detonate_returns_skipped_when_no_device(client, tmp_path):
    fake_apk = tmp_path / "sample.apk"
    fake_apk.write_bytes(b"PK\x03\x04fake apk bytes")

    response = client.post("/internal/v1/detonate", json={
        "job_id": "job-no-device",
        "apk_path": str(fake_apk),
        "ai_findings": [
            {"title": "SMS interception", "description": "reads incoming SMS"},
        ],
    })

    assert response.status_code == 200
    body = response.json()

    assert body["sandbox_status"] == "SKIPPED"
    assert body["findings"] == []
    assert body["behaviours_confirmed"] == 0
    assert body["sandbox_score_raw"] == 0.0
    assert body["anti_evasion_detected"] is False
    assert len(body["discrepancy_notes"]) >= 1
    assert "device" in body["discrepancy_notes"][0].lower()


def test_detonate_404s_on_missing_apk(client):
    response = client.post("/internal/v1/detonate", json={
        "job_id": "job-missing-apk",
        "apk_path": "/nonexistent/path.apk",
        "ai_findings": [],
    })
    assert response.status_code == 404


def test_health_reports_device_state(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["device_connected"] is False
