"""
Incident state machine tests against the real HTTP endpoint.
Uses TestClient with a temporary SQLite database (see conftest.py) and the
real /api/v1/jobs/{job_id}/incident-state route in app.main.
"""

import uuid
from datetime import datetime

import pytest

from app.database import SessionLocal
from app.models import AnalysisJob


def _create_job(incident_state: str = "OPEN") -> str:
    job_id = f"incident-{uuid.uuid4()}"
    db = SessionLocal()
    try:
        db.add(AnalysisJob(
            job_id=job_id,
            source="ANALYST_UPLOAD",
            apk_filename="sample.apk",
            status="COMPLETED",
            incident_state=incident_state,
        ))
        db.commit()
    finally:
        db.close()
    return job_id


def _post_state(client, job_id: str, new_state: str):
    return client.post(
        f"/api/v1/jobs/{job_id}/incident-state",
        json={"new_state": new_state},
    )


def _get_job_row(job_id: str) -> AnalysisJob:
    db = SessionLocal()
    try:
        return db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
    finally:
        db.close()


class TestIncidentStateMachine:
    """Real state transitions through the endpoint."""

    def test_open_to_under_review(self, client):
        job_id = _create_job("OPEN")
        response = _post_state(client, job_id, "UNDER_REVIEW")
        assert response.status_code == 200
        assert response.json() == {"job_id": job_id, "incident_state": "UNDER_REVIEW"}
        row = _get_job_row(job_id)
        assert row.incident_state == "UNDER_REVIEW"
        assert row.incident_under_review_at is not None

    def test_under_review_to_actioned(self, client):
        job_id = _create_job("UNDER_REVIEW")
        response = _post_state(client, job_id, "ACTIONED")
        assert response.status_code == 200
        assert _get_job_row(job_id).incident_state == "ACTIONED"
        assert _get_job_row(job_id).incident_actioned_at is not None

    def test_under_review_to_open(self, client):
        job_id = _create_job("UNDER_REVIEW")
        response = _post_state(client, job_id, "OPEN")
        assert response.status_code == 200
        assert _get_job_row(job_id).incident_state == "OPEN"

    def test_actioned_to_closed(self, client):
        job_id = _create_job("ACTIONED")
        response = _post_state(client, job_id, "CLOSED")
        assert response.status_code == 200
        assert _get_job_row(job_id).incident_state == "CLOSED"
        assert _get_job_row(job_id).incident_closed_at is not None

    def test_actioned_to_under_review(self, client):
        job_id = _create_job("ACTIONED")
        response = _post_state(client, job_id, "UNDER_REVIEW")
        assert response.status_code == 200
        assert _get_job_row(job_id).incident_state == "UNDER_REVIEW"

    def test_closed_is_terminal(self, client):
        job_id = _create_job("CLOSED")
        response = _post_state(client, job_id, "OPEN")
        assert response.status_code == 400
        assert "Invalid transition" in response.json()["detail"]
        assert _get_job_row(job_id).incident_state == "CLOSED"

    def test_invalid_transition_open_to_closed(self, client):
        job_id = _create_job("OPEN")
        response = _post_state(client, job_id, "CLOSED")
        assert response.status_code == 400
        assert _get_job_row(job_id).incident_state == "OPEN"

    def test_invalid_transition_open_to_actioned(self, client):
        job_id = _create_job("OPEN")
        response = _post_state(client, job_id, "ACTIONED")
        assert response.status_code == 400

    def test_unknown_state_value_is_rejected(self, client):
        job_id = _create_job("OPEN")
        response = _post_state(client, job_id, "BOGUS")
        assert response.status_code == 400
        assert _get_job_row(job_id).incident_state == "OPEN"

    def test_unknown_job_returns_404(self, client):
        response = _post_state(client, "no-such-job", "UNDER_REVIEW")
        assert response.status_code == 404

    def test_missing_body_field_returns_422(self, client):
        job_id = _create_job("OPEN")
        response = client.post(f"/api/v1/jobs/{job_id}/incident-state", json={})
        assert response.status_code == 422
