"""
Stage 5 scoring unit tests.
Tests deterministic scoring logic including boundary values.
"""

import pytest
from app.stage5_scoring import calculate_risk_score, calculate_sandbox_score
from app.contracts import Severity


class TestRiskScoring:
    """Test risk score calculation logic."""
    
    def test_critical_severity_boundary(self):
        """Test CRITICAL severity boundary (70+)."""
        # Just below boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 45.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 24.0}  # Total: 69.0
        )
        assert result.total_score == 69.0
        assert result.severity == Severity.HIGH
        
        # At boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 45.0, "job_id": "test2"},
            sandbox_result={"sandbox_score_raw": 25.0}  # Total: 70.0
        )
        assert result.total_score == 70.0
        assert result.severity == Severity.CRITICAL
        
        # Above boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 50.0, "job_id": "test3"},
            sandbox_result={"sandbox_score_raw": 25.0}  # Total: 75.0
        )
        assert result.total_score == 75.0
        assert result.severity == Severity.CRITICAL
    
    def test_high_severity_boundary(self):
        """Test HIGH severity boundary (40-69)."""
        # Just below boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 19.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 20.0}  # Total: 39.0
        )
        assert result.total_score == 39.0
        assert result.severity == Severity.MEDIUM
        
        # At boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 20.0, "job_id": "test2"},
            sandbox_result={"sandbox_score_raw": 20.0}  # Total: 40.0
        )
        assert result.total_score == 40.0
        assert result.severity == Severity.HIGH
    
    def test_medium_severity_boundary(self):
        """Test MEDIUM severity boundary (20-39)."""
        # Just below boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 9.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 10.0}  # Total: 19.0
        )
        assert result.total_score == 19.0
        assert result.severity == Severity.LOW
        
        # At boundary
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 10.0, "job_id": "test2"},
            sandbox_result={"sandbox_score_raw": 10.0}  # Total: 20.0
        )
        assert result.total_score == 20.0
        assert result.severity == Severity.MEDIUM
    
    def test_low_severity(self):
        """Test LOW severity (0-19)."""
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 5.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 5.0}  # Total: 10.0
        )
        assert result.total_score == 10.0
        assert result.severity == Severity.LOW
    
    def test_score_capping(self):
        """Test that total score is capped at 100."""
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 75.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 30.0}  # Would be 105.0
        )
        assert result.total_score == 100.0  # Capped at 100
    
    def test_medium_band_manual_review(self):
        """Test that MEDIUM band always triggers manual review."""
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 15.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 10.0}  # Total: 25.0 (MEDIUM)
        )
        assert result.severity == Severity.MEDIUM
        assert result.requires_manual_review is True
    
    def test_escalated_ai_status_triggers_review(self):
        """Test that ESCALATED AI status triggers manual review."""
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 10.0, "status": "ESCALATED", "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 5.0}  # Total: 15.0 (LOW)
        )
        assert result.severity == Severity.LOW
        assert result.requires_manual_review is True  # Due to ESCALATED status
    
    def test_failed_sandbox_triggers_review(self):
        """Test that FAILED sandbox status triggers manual review."""
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 10.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 5.0, "sandbox_status": "FAILED"}
        )
        assert result.requires_manual_review is True  # Due to FAILED sandbox
    
    def test_skipped_sandbox_triggers_review(self):
        """Test that SKIPPED sandbox status triggers manual review."""
        result = calculate_risk_score(
            ai_result={"ai_score_raw": 10.0, "job_id": "test1"},
            sandbox_result={"sandbox_score_raw": 5.0, "sandbox_status": "SKIPPED"}
        )
        assert result.requires_manual_review is True  # Due to SKIPPED sandbox
    
    def test_no_results(self):
        """Test scoring with no results."""
        result = calculate_risk_score(
            ai_result=None,
            sandbox_result=None
        )
        assert result.total_score == 0.0
        assert result.severity == Severity.LOW
        assert result.requires_manual_review is False


class TestSandboxScoring:
    """Test sandbox score calculation."""
    
    def test_critical_findings(self):
        """Test that CRITICAL findings contribute 8 points each."""
        score = calculate_sandbox_score(
            behaviours_predicted=2,
            behaviours_confirmed=2,
            findings_confirmed_critical=2,
            findings_confirmed_high=0,
            anti_evasion_detected=False
        )
        assert score == 16.0  # 2 * 8
    
    def test_high_findings(self):
        """Test that HIGH findings contribute 5 points each."""
        score = calculate_sandbox_score(
            behaviours_predicted=2,
            behaviours_confirmed=2,
            findings_confirmed_critical=0,
            findings_confirmed_high=2,
            anti_evasion_detected=False
        )
        assert score == 10.0  # 2 * 5
    
    def test_medium_low_findings(self):
        """Test that MEDIUM/LOW findings contribute 2 points each."""
        score = calculate_sandbox_score(
            behaviours_predicted=3,
            behaviours_confirmed=3,
            findings_confirmed_critical=0,
            findings_confirmed_high=0,
            anti_evasion_detected=False
        )
        assert score == 6.0  # 3 * 2
    
    def test_anti_evasion_bonus(self):
        """Test that anti-evasion detection adds 3 points."""
        score = calculate_sandbox_score(
            behaviours_predicted=1,
            behaviours_confirmed=1,
            findings_confirmed_critical=0,
            findings_confirmed_high=0,
            anti_evasion_detected=True
        )
        assert score == 5.0  # 1 * 2 + 3
    
    def test_score_capping(self):
        """Test that sandbox score is capped at 25."""
        score = calculate_sandbox_score(
            behaviours_predicted=10,
            behaviours_confirmed=10,
            findings_confirmed_critical=10,
            findings_confirmed_high=0,
            anti_evasion_detected=True
        )
        assert score == 25.0  # Capped at 25 (would be 83 otherwise)
    
    def test_mixed_findings(self):
        """Test mixed finding types."""
        score = calculate_sandbox_score(
            behaviours_predicted=5,
            behaviours_confirmed=5,
            findings_confirmed_critical=1,  # 8 points
            findings_confirmed_high=2,      # 10 points
            anti_evasion_detected=True      # 3 points
        )
        # 1*8 + 2*5 + 2*2 (remaining) + 3 = 8 + 10 + 4 + 3 = 25
        assert score == 25.0
