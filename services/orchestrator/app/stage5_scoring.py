"""
Stage 5: Risk Scoring & Consolidation.
Deterministic scoring logic combining AI and sandbox results.
"""

from typing import Optional, Dict, Any
from .contracts import (
    AIEngineResult, SandboxResult, RiskScoreResult, 
    Severity, FindingSeverity, AIStageStatus, SandboxStatus
)


def calculate_risk_score(
    ai_result: Optional[Dict[str, Any]], 
    sandbox_result: Optional[Dict[str, Any]]
) -> RiskScoreResult:
    """
    Calculate consolidated risk score from AI and sandbox results.
    
    Scoring logic:
    - AI score: 0-75 points (from AI Engine)
    - Sandbox score: 0-25 points (from sandbox corroboration)
    - Total score: min(100, ai_score + sandbox_score)
    - Severity bands: CRITICAL (70-100), HIGH (40-69), MEDIUM (20-39), LOW (0-19)
    - MEDIUM band always triggers manual review
    """
    
    # Extract scores with defaults
    ai_score = 0.0
    sandbox_score = 0.0
    
    if ai_result:
        ai_score = ai_result.get("ai_score_raw", 0.0)
    
    if sandbox_result:
        sandbox_score = sandbox_result.get("sandbox_score_raw", 0.0)
    
    # Calculate total score (capped at 100)
    total_score = min(100.0, ai_score + sandbox_score)
    
    # Determine severity
    if total_score >= 70:
        severity = Severity.CRITICAL
    elif total_score >= 40:
        severity = Severity.HIGH
    elif total_score >= 20:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW
    
    # Determine if manual review is required.
    # BUG FIX: Python's `or` returns whichever operand it stops on, not a
    # bool. When ai_result and sandbox_result are both None (e.g. no AI or
    # sandbox data is available yet) and severity isn't MEDIUM, this used to
    # evaluate to `None` instead of `False` - and RiskScoreResult declares
    # requires_manual_review as a strict bool field, so Pydantic rejected it
    # with a ValidationError on every "no results yet" case. Wrap in bool().
    requires_manual_review = bool(
        severity == Severity.MEDIUM
        or (ai_result and ai_result.get("status") == "ESCALATED")
        or (sandbox_result and sandbox_result.get("sandbox_status") in ["FAILED", "SKIPPED"])
    )
    
    # Build scoring rationale
    rationale_parts = [
        f"AI Score: {ai_score:.1f}/75",
        f"Sandbox Score: {sandbox_score:.1f}/25",
        f"Total Score: {total_score:.1f}/100",
        f"Severity: {severity.value}"
    ]
    
    if requires_manual_review:
        if severity == Severity.MEDIUM:
            rationale_parts.append("Manual review required: MEDIUM severity band")
        elif ai_result and ai_result.get("status") == "ESCALATED":
            rationale_parts.append("Manual review required: AI analysis escalated")
        elif sandbox_result and sandbox_result.get("sandbox_status") in ["FAILED", "SKIPPED"]:
            rationale_parts.append(f"Manual review required: Sandbox {sandbox_result.get('sandbox_status')}")
    
    scoring_rationale = ". ".join(rationale_parts)
    
    return RiskScoreResult(
        job_id=ai_result.get("job_id") if ai_result else (sandbox_result.get("job_id") if sandbox_result else "unknown"),
        ai_score=ai_score,
        sandbox_score=sandbox_score,
        total_score=total_score,
        severity=severity,
        requires_manual_review=requires_manual_review,
        scoring_rationale=scoring_rationale
    )


def calculate_sandbox_score(
    behaviours_predicted: int,
    behaviours_confirmed: int,
    findings_confirmed_critical: int,
    findings_confirmed_high: int,
    anti_evasion_detected: bool
) -> float:
    """
    Calculate sandbox score (0-25 points).
    
    Scoring:
    - Confirmed CRITICAL behaviors: 8 points each
    - Confirmed HIGH behaviors: 5 points each
    - Confirmed MEDIUM/LOW behaviors: 2 points each
    - Anti-evasion detection: +3 points (risk signal)
    - Max: 25 points
    """
    score = 0.0
    
    # Confirmed behaviors
    score += findings_confirmed_critical * 8.0
    score += findings_confirmed_high * 5.0
    
    # Remaining confirmed behaviors (MEDIUM/LOW)
    remaining_confirmed = behaviours_confirmed - findings_confirmed_critical - findings_confirmed_high
    if remaining_confirmed > 0:
        score += remaining_confirmed * 2.0
    
    # Anti-evasion detection
    if anti_evasion_detected:
        score += 3.0
    
    # Cap at 25
    return min(25.0, score)
