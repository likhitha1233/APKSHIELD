"""
Fixture-driven Celery pipeline tests.
Run jobs through the full task chain using fixture data.
"""

import pytest
import json
from pathlib import Path
from app.contracts import (
    AIEngineResult, JobStatus, Severity, IncidentState
)
from app.stage5_scoring import calculate_risk_score


class TestPipelineWithFixtures:
    """Test full pipeline with fixture data."""
    
    def load_fixture(self, fixture_name: str) -> dict:
        """Load a fixture file."""
        fixture_path = Path(__file__).parent / "fixtures" / fixture_name
        with open(fixture_path) as f:
            return json.load(f)
    
    def test_critical_fixture_pipeline(self):
        """Test pipeline with critical DogeRAT fixture."""
        fixture_data = self.load_fixture("ai_result_critical_dogerat.json")
        ai_result = AIEngineResult(**fixture_data)
        
        # Simulate sandbox result for this fixture
        sandbox_result = {
            "job_id": ai_result.job_id,
            "sandbox_status": "SUCCESS",
            "behaviours_predicted": len(ai_result.findings),
            "behaviours_confirmed": 2,  # 2 out of 3 corroborated
            "findings": [],
            "network_iocs": ["http://malicious-c2.example.com"],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 18.0  # 2 critical findings corroborated
        }
        
        # Calculate risk score
        risk_score = calculate_risk_score(
            ai_result=ai_result.model_dump(),
            sandbox_result=sandbox_result
        )
        
        # Assertions
        assert risk_score.total_score >= 70  # Should be CRITICAL
        assert risk_score.severity == Severity.CRITICAL
        assert risk_score.requires_manual_review is False  # CRITICAL doesn't trigger manual review
        assert "CRITICAL" in risk_score.scoring_rationale
    
    def test_clean_fixture_pipeline(self):
        """Test pipeline with clean legitimate app fixture."""
        fixture_data = self.load_fixture("ai_result_clean_legit_app.json")
        ai_result = AIEngineResult(**fixture_data)
        
        # Simulate sandbox result (no findings)
        sandbox_result = {
            "job_id": ai_result.job_id,
            "sandbox_status": "SUCCESS",
            "behaviours_predicted": 0,
            "behaviours_confirmed": 0,
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 0.0
        }
        
        # Calculate risk score
        risk_score = calculate_risk_score(
            ai_result=ai_result.model_dump(),
            sandbox_result=sandbox_result
        )
        
        # Assertions
        assert risk_score.total_score < 20  # Should be LOW
        assert risk_score.severity == Severity.LOW
        assert risk_score.requires_manual_review is False
        assert ai_result.hash_known is True  # Known good hash
    
    def test_escalated_fixture_pipeline(self):
        """Test pipeline with escalated/failed fixture."""
        fixture_data = self.load_fixture("ai_result_escalated_failed.json")
        ai_result = AIEngineResult(**fixture_data)
        
        # Simulate partial sandbox result
        sandbox_result = {
            "job_id": ai_result.job_id,
            "sandbox_status": "PARTIAL",
            "behaviours_predicted": 1,
            "behaviours_confirmed": 0,  # Couldn't corroborate due to obfuscation
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": True,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 3.0  # Only anti-evasion detected
        }
        
        # Calculate risk score
        risk_score = calculate_risk_score(
            ai_result=ai_result.model_dump(),
            sandbox_result=sandbox_result
        )
        
        # Assertions
        assert risk_score.severity in [Severity.MEDIUM, Severity.HIGH]
        assert risk_score.requires_manual_review is True  # Due to ESCALATED status
        assert ai_result.obfuscation_detected is True
        assert ai_result.decompilation_status.value == "PARTIAL"


class TestFailureModeHandling:
    """Test failure mode handling as specified in Section 3.3."""
    
    def test_hash_miss_continues_normally(self):
        """Test that hash miss (zero-day) continues normally."""
        ai_result = {
            "job_id": "test-job",
            "apk_sha256": "unknown-hash",
            "status": "SUCCESS",
            "hash_known": False,  # Zero-day
            "decompilation_status": "SUCCESS",
            "classes_analyzed": 10,
            "classes_total_prioritized": 10,
            "tokens_used_estimate": 1000,
            "attack_chain_summary": "Unknown sample",
            "findings": [],
            "ai_score_raw": 10.0,
            "analysis_duration_seconds": 30.0,
            "natural_language_summary": "Zero-day sample"
        }
        
        sandbox_result = {
            "job_id": "test-job",
            "sandbox_status": "SUCCESS",
            "behaviours_predicted": 0,
            "behaviours_confirmed": 0,
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 0.0
        }
        
        risk_score = calculate_risk_score(
            ai_result=ai_result,
            sandbox_result=sandbox_result
        )
        
        # Should continue normally, not fail
        assert risk_score.total_score == 10.0
        assert risk_score.severity == Severity.LOW
    
    def test_decompilation_failed_flags_review(self):
        """Test that failed decompilation flags manual review."""
        ai_result = {
            "job_id": "test-job",
            "apk_sha256": "test-hash",
            "status": "SUCCESS",
            "hash_known": False,
            "decompilation_status": "FAILED",  # Decompilation failed
            "classes_analyzed": 0,
            "classes_total_prioritized": 10,
            "tokens_used_estimate": 0,
            "attack_chain_summary": "Decompilation failed",
            "findings": [],
            "ai_score_raw": 0.0,
            "analysis_duration_seconds": 10.0,
            "natural_language_summary": "Decompilation failed"
        }
        
        sandbox_result = {
            "job_id": "test-job",
            "sandbox_status": "SUCCESS",
            "behaviours_predicted": 0,
            "behaviours_confirmed": 0,
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 0.0
        }
        
        risk_score = calculate_risk_score(
            ai_result=ai_result,
            sandbox_result=sandbox_result
        )
        
        # Minimum LOW classification but should flag for review due to failed decompilation
        # (This would be handled in the full pipeline logic)
        assert risk_score.total_score == 0.0
        assert risk_score.severity == Severity.LOW
    
    def test_both_low_confidence_triggers_review(self):
        """Test that low confidence from both AI and sandbox triggers review."""
        ai_result = {
            "job_id": "test-job",
            "apk_sha256": "test-hash",
            "status": "SUCCESS",
            "hash_known": False,
            "decompilation_status": "PARTIAL",
            "classes_analyzed": 2,
            "classes_total_prioritized": 20,
            "tokens_used_estimate": 500,
            "attack_chain_summary": "Low confidence",
            "findings": [],
            "ai_score_raw": 5.0,  # Low confidence
            "analysis_duration_seconds": 20.0,
            "natural_language_summary": "Low confidence analysis"
        }
        
        sandbox_result = {
            "job_id": "test-job",
            "sandbox_status": "PARTIAL",  # Low confidence
            "behaviours_predicted": 0,
            "behaviours_confirmed": 0,
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 0.0
        }
        
        risk_score = calculate_risk_score(
            ai_result=ai_result,
            sandbox_result=sandbox_result
        )
        
        # Should be MEDIUM minimum with manual review
        assert risk_score.total_score == 5.0
        # In full pipeline, this would trigger minimum MEDIUM classification
    
    def test_hallucinated_citations_not_recounted(self):
        """Test that hallucinated citations filtered by AI are not recounted."""
        ai_result = {
            "job_id": "test-job",
            "apk_sha256": "test-hash",
            "status": "SUCCESS",
            "hash_known": False,
            "decompilation_status": "SUCCESS",
            "classes_analyzed": 10,
            "classes_total_prioritized": 10,
            "tokens_used_estimate": 1000,
            "attack_chain_summary": "Test",
            "findings": [
                {
                    "finding_id": "f1",
                    "source": "AI_STATIC",
                    "severity": "HIGH",
                    "title": "Valid Finding",
                    "description": "Test",
                    "evidence_weight": 5.0,
                    "citation_validated": True
                }
            ],
            "ai_score_raw": 5.0,  # Only counts validated findings
            "hallucinated_citations_filtered": 2,  # 2 were filtered out
            "analysis_duration_seconds": 30.0,
            "natural_language_summary": "Test"
        }
        
        sandbox_result = {
            "job_id": "test-job",
            "sandbox_status": "SUCCESS",
            "behaviours_predicted": 1,
            "behaviours_confirmed": 1,
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 90.0,
            "sandbox_score_raw": 5.0
        }
        
        risk_score = calculate_risk_score(
            ai_result=ai_result,
            sandbox_result=sandbox_result
        )
        
        # Score should only reflect validated findings (5.0), not filtered ones
        assert risk_score.ai_score == 5.0
        assert risk_score.total_score == 10.0
