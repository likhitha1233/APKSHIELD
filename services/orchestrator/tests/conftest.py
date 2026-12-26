"""
Pytest configuration and fixtures.
"""

import pytest
import sys
from pathlib import Path

# Add app directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))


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
