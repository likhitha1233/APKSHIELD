"""
Pytest configuration and fixtures.
"""

import os
import sys
import tempfile
from pathlib import Path

# Test environment: temporary SQLite database and temp storage directories,
# configured through environment variables before app.database is imported.
_TEST_TMP = tempfile.mkdtemp(prefix="apkshield-tests-")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TEST_TMP}/test.db")
os.environ.setdefault("APK_STORAGE_PATH", f"{_TEST_TMP}/apks")
os.environ.setdefault("REPORT_STORAGE_PATH", f"{_TEST_TMP}/reports")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")

import pytest

# Add app directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))


@pytest.fixture
def client():
    """TestClient against the real app with the temporary SQLite database."""
    from fastapi.testclient import TestClient
    from app.database import engine
    from app.main import app
    from app.models import Base

    Base.metadata.create_all(bind=engine)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def sample_ai_result():
    """Sample AI result for testing."""
    from app.contracts import AIEngineResult, Finding, FindingSource, FindingSeverity, DecompilationStatus, AIStageStatus
    
    return AIEngineResult(
        job_id="test-job-123",
        apk_sha256="abc123",
        status=AIStageStatus.SUCCESS,
        hash_known=False,
        decompilation_status=DecompilationStatus.SUCCESS,
        classes_analyzed=10,
        classes_total_prioritized=10,
        tokens_used_estimate=1000,
        attack_chain_summary="Test attack chain",
        findings=[
            Finding(
                finding_id="f1",
                source=FindingSource.AI_STATIC,
                severity=FindingSeverity.CRITICAL,
                title="Test Finding",
                description="Test description",
                evidence_weight=10.0
            )
        ],
        ai_score_raw=25.0,
        analysis_duration_seconds=30.0,
        natural_language_summary="Test summary"
    )


@pytest.fixture
def sample_sandbox_result():
    """Sample sandbox result for testing."""
    return {
        "job_id": "test-job-123",
        "sandbox_status": "SUCCESS",
        "behaviours_predicted": 1,
        "behaviours_confirmed": 1,
        "findings": [],
        "network_iocs": [],
        "anti_evasion_detected": False,
        "dwell_time_seconds": 90.0,
        "sandbox_score_raw": 8.0
    }
