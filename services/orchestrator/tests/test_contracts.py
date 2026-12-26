"""
Contract conformance tests.
Ensure all payloads validate against the frozen schema.
"""

import pytest
import json
from pathlib import Path
from app.contracts import (
    AnalyzeRequest, AnalyzeAccepted, AIEngineResult,
    SandboxResult, RiskScoreResult, AnalysisJob,
    Severity, FindingSeverity, FindingSource,
    JobStatus, IncidentState, DecompilationStatus,
    AIStageStatus, SandboxStatus, Finding
)


class TestContractValidation:
    """Test that contract schemas validate correctly."""
    
    def test_analyze_request_validation(self):
        """Test AnalyzeRequest schema validation."""
        request = AnalyzeRequest(
            job_id="test-job-123",
            apk_storage_path="/data/apks/test.apk",
            callback_url="http://orchestrator:8000/internal/v1/callback",
            submitted_source="ANALYST_UPLOAD"
        )
        assert request.job_id == "test-job-123"
        assert request.submitted_source == "ANALYST_UPLOAD"
        
        # Test JSON serialization
        json_str = request.model_dump_json()
        assert "job_id" in json_str
    
    def test_analyze_accepted_validation(self):
        """Test AnalyzeAccepted schema validation."""
        accepted = AnalyzeAccepted(job_id="test-job-123")
        assert accepted.accepted is True
        assert accepted.job_id == "test-job-123"
    
    def test_ai_engine_result_validation(self):
        """Test AIEngineResult schema validation."""
        result = AIEngineResult(
            job_id="test-job-123",
            apk_sha256="abc123",
            status=AIStageStatus.SUCCESS,
            hash_known=False,
            decompilation_status=DecompilationStatus.SUCCESS,
            classes_analyzed=10,
            classes_total_prioritized=10,
            tokens_used_estimate=1000,
            attack_chain_summary="Test summary",
            findings=[],
            ai_score_raw=25.0,
            analysis_duration_seconds=30.0,
            natural_language_summary="Test natural language summary"
        )
        assert result.status == AIStageStatus.SUCCESS
        assert result.ai_score_raw == 25.0
        assert 0 <= result.ai_score_raw <= 75
    
    def test_ai_engine_result_with_findings(self):
        """Test AIEngineResult with findings."""
        finding = Finding(
            finding_id="f1",
            source=FindingSource.AI_STATIC,
            severity=FindingSeverity.CRITICAL,
            title="Test Finding",
            description="Test description",
            evidence_weight=10.0
        )
        
        result = AIEngineResult(
            job_id="test-job-123",
            apk_sha256="abc123",
            status=AIStageStatus.SUCCESS,
            hash_known=False,
            decompilation_status=DecompilationStatus.SUCCESS,
            classes_analyzed=10,
            classes_total_prioritized=10,
            tokens_used_estimate=1000,
            attack_chain_summary="Test summary",
            findings=[finding],
            ai_score_raw=25.0,
            analysis_duration_seconds=30.0,
            natural_language_summary="Test natural language summary"
        )
        assert len(result.findings) == 1
        assert result.findings[0].source == FindingSource.AI_STATIC
    
    def test_sandbox_result_validation(self):
        """Test SandboxResult schema validation."""
        result = SandboxResult(
            job_id="test-job-123",
            sandbox_status=SandboxStatus.SUCCESS,
            behaviours_predicted=3,
            behaviours_confirmed=2,
            findings=[],
            network_iocs=[],
            anti_evasion_detected=False,
            dwell_time_seconds=90.0,
            sandbox_score_raw=15.0
        )
        assert result.sandbox_status == SandboxStatus.SUCCESS
        assert result.sandbox_score_raw == 15.0
        assert 0 <= result.sandbox_score_raw <= 25
    
    def test_risk_score_result_validation(self):
        """Test RiskScoreResult schema validation."""
        result = RiskScoreResult(
            job_id="test-job-123",
            ai_score=25.0,
            sandbox_score=15.0,
            total_score=40.0,
            severity=Severity.HIGH,
            requires_manual_review=False,
            scoring_rationale="Test rationale"
        )
        assert result.total_score == 40.0
        assert result.severity == Severity.HIGH
        assert 0 <= result.total_score <= 100
    
    def test_analysis_job_validation(self):
        """Test AnalysisJob schema validation."""
        job = AnalysisJob(
            job_id="test-job-123",
            submitted_at="2024-01-01T00:00:00",
            source="ANALYST_UPLOAD",
            apk_filename="test.apk",
            status=JobStatus.QUEUED,
            incident_state=IncidentState.OPEN
        )
        assert job.status == JobStatus.QUEUED
        assert job.incident_state == IncidentState.OPEN
    
    def test_finding_with_corroboration(self):
        """Test Finding with runtime corroboration."""
        finding = Finding(
            finding_id="f1",
            source=FindingSource.SANDBOX_DYNAMIC,
            severity=FindingSeverity.HIGH,
            title="Runtime Finding",
            description="Test description",
            evidence_weight=5.0,
            corroborated_at_runtime=True
        )
        assert finding.corroborated_at_runtime is True
        assert finding.source == FindingSource.SANDBOX_DYNAMIC


class TestFixtureValidation:
    """Test that fixture files conform to the contract."""
    
    def test_critical_fixture_conforms(self):
        """Test that critical fixture validates against AIEngineResult."""
        fixture_path = Path(__file__).parent / "fixtures" / "ai_result_critical_dogerat.json"
        with open(fixture_path) as f:
            fixture_data = json.load(f)
        
        result = AIEngineResult(**fixture_data)
        assert result.status == AIStageStatus.SUCCESS
        assert result.ai_score_raw == 65.0
        assert len(result.findings) == 3
        assert result.findings[0].severity == FindingSeverity.CRITICAL
    
    def test_clean_fixture_conforms(self):
        """Test that clean fixture validates against AIEngineResult."""
        fixture_path = Path(__file__).parent / "fixtures" / "ai_result_clean_legit_app.json"
        with open(fixture_path) as f:
            fixture_data = json.load(f)
        
        result = AIEngineResult(**fixture_data)
        assert result.status == AIStageStatus.SUCCESS
        assert result.hash_known is True
        assert len(result.findings) == 0
        assert result.ai_score_raw == 4.0
    
    def test_escalated_fixture_conforms(self):
        """Test that escalated fixture validates against AIEngineResult."""
        fixture_path = Path(__file__).parent / "fixtures" / "ai_result_escalated_failed.json"
        with open(fixture_path) as f:
            fixture_data = json.load(f)
        
        result = AIEngineResult(**fixture_data)
        assert result.status == AIStageStatus.ESCALATED
        assert result.obfuscation_detected is True
        assert result.hallucinated_citations_filtered == 1
        assert result.ai_score_raw == 42.0


class TestEnumValues:
    """Test enum values are correct."""
    
    def test_severity_enum(self):
        """Test Severity enum values."""
        assert Severity.CRITICAL.value == "CRITICAL"
        assert Severity.HIGH.value == "HIGH"
        assert Severity.MEDIUM.value == "MEDIUM"
        assert Severity.LOW.value == "LOW"
    
    def test_job_status_enum(self):
        """Test JobStatus enum values."""
        assert JobStatus.QUEUED.value == "QUEUED"
        assert JobStatus.COMPLETED.value == "COMPLETED"
        assert JobStatus.FAILED.value == "FAILED"
        assert JobStatus.ESCALATED_MANUAL_REVIEW.value == "ESCALATED_MANUAL_REVIEW"
    
    def test_incident_state_enum(self):
        """Test IncidentState enum values."""
        assert IncidentState.OPEN.value == "OPEN"
        assert IncidentState.UNDER_REVIEW.value == "UNDER_REVIEW"
        assert IncidentState.ACTIONED.value == "ACTIONED"
        assert IncidentState.CLOSED.value == "CLOSED"
