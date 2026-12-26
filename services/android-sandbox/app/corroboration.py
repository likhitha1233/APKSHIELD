"""
Turns raw Frida `send()` messages into the sandbox's contribution to the
pipeline: contract-shaped Findings (source=SANDBOX_DYNAMIC), a
behaviours_predicted/behaviours_confirmed count, and a sandbox_score_raw
in [0, 25], matching stage5_scoring.calculate_sandbox_score()'s point
values exactly so the two stay in agreement.

This is pure logic with no I/O, so it's fully unit-testable without a
device or Frida attached - see tests/test_corroboration.py.
"""

import uuid
from typing import Any, Dict, List

SEVERITY_POINTS = {
    "CRITICAL": 8.0,
    "HIGH": 5.0,
    "MEDIUM": 2.0,
    "LOW": 2.0,
    "INFO": 2.0,
}

# Frida hook `type` field -> a normalized behaviour tag we can match
# against AI-predicted finding titles/descriptions.
HOOK_TYPE_TO_BEHAVIOUR = {
    "sms_interception": "sms_interception",
    "accessibility_overlay": "accessibility_overlay",
    "network_exfiltration": "network_exfiltration",
    "data_exfiltration": "network_exfiltration",
}


def _behaviour_tags_from_ai_finding(ai_finding: Dict[str, Any]) -> set:
    """Best-effort keyword match between an AI-predicted finding's text and
    the behaviour tags our hooks can actually observe. There's no shared
    taxonomy in the contract for this, so this is intentionally a simple,
    auditable substring match rather than anything opaque."""
    text = f"{ai_finding.get('title', '')} {ai_finding.get('description', '')}".lower()
    tags = set()
    if "sms" in text or "otp" in text:
        tags.add("sms_interception")
    if "overlay" in text or "accessibility" in text:
        tags.add("accessibility_overlay")
    if "exfilt" in text or "network" in text or "c2" in text:
        tags.add("network_exfiltration")
    return tags


def _calculate_sandbox_score(
    behaviours_confirmed: int,
    findings_confirmed_critical: int,
    findings_confirmed_high: int,
    anti_evasion_detected: bool,
) -> float:
    """
    Deliberately kept identical in shape to
    orchestrator/app/stage5_scoring.py::calculate_sandbox_score(), which is
    the version of record used in Stage 5's consolidated scoring. This
    sandbox service is a separately deployed process (own Dockerfile, own
    dependency set) so it can't import across the service boundary - this
    is an intentional, documented duplication, not a drift risk, as long as
    both copies keep matching point values:
      CRITICAL confirmed: 8 pts, HIGH confirmed: 5 pts, MEDIUM/LOW: 2 pts,
      anti-evasion: +3 pts, capped at 25.
    """
    score = 0.0
    score += findings_confirmed_critical * 8.0
    score += findings_confirmed_high * 5.0

    remaining_confirmed = behaviours_confirmed - findings_confirmed_critical - findings_confirmed_high
    if remaining_confirmed > 0:
        score += remaining_confirmed * 2.0

    if anti_evasion_detected:
        score += 3.0

    return min(25.0, score)


def build_sandbox_findings(
    frida_messages: List[Dict[str, Any]],
    ai_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Args:
        frida_messages: raw payloads captured from the hook scripts'
            send({...}) calls (see frida_runner.run_frida_session).
        ai_findings: the AI Engine's Stage 3 findings for this job
            (contracts.Finding, as dicts), used only to mark
            corroborated_at_runtime and to compute behaviours_predicted.

    Returns a dict with: findings (list of contract-shaped dicts),
    behaviours_predicted, behaviours_confirmed, network_iocs,
    anti_evasion_detected, sandbox_score_raw.
    """
    observed_tags = set()
    findings = []
    network_iocs = []

    for msg in frida_messages:
        hook_type = msg.get("type")
        behaviour = HOOK_TYPE_TO_BEHAVIOUR.get(hook_type)
        if behaviour is None:
            continue
        observed_tags.add(behaviour)

        severity = str(msg.get("severity", "MEDIUM")).upper()
        if severity not in SEVERITY_POINTS:
            severity = "MEDIUM"

        ioc = msg.get("ioc")
        if ioc:
            network_iocs.append(ioc)

        findings.append({
            "finding_id": f"SBX-{uuid.uuid4().hex[:8].upper()}",
            "source": "SANDBOX_DYNAMIC",
            "severity": severity,
            "title": behaviour.replace("_", " ").title(),
            "class_name": msg.get("class_name"),
            "method_signature": msg.get("method_signature"),
            "description": msg.get("description", f"Runtime behaviour observed: {behaviour}"),
            "evidence_weight": float(msg.get("evidence_weight", SEVERITY_POINTS[severity])),
            "citation_validated": True,  # runtime observation, not a static-analysis citation
            "corroborated_at_runtime": True,
        })

    # Anti-evasion signal: an app that behaves very differently when it
    # detects instrumentation (nothing observed at all despite AI predicting
    # multiple high-confidence behaviours) is itself a signal worth scoring.
    predicted_tags = set()
    for ai_finding in ai_findings:
        predicted_tags |= _behaviour_tags_from_ai_finding(ai_finding)

    behaviours_predicted = len(predicted_tags)
    behaviours_confirmed = len(predicted_tags & observed_tags)
    anti_evasion_detected = bool(predicted_tags) and behaviours_confirmed == 0 and len(frida_messages) == 0

    findings_confirmed_critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    findings_confirmed_high = sum(1 for f in findings if f["severity"] == "HIGH")

    sandbox_score_raw = _calculate_sandbox_score(
        behaviours_confirmed=behaviours_confirmed,
        findings_confirmed_critical=findings_confirmed_critical,
        findings_confirmed_high=findings_confirmed_high,
        anti_evasion_detected=anti_evasion_detected,
    )

    return {
        "findings": findings,
        "behaviours_predicted": behaviours_predicted,
        "behaviours_confirmed": behaviours_confirmed,
        "network_iocs": sorted(set(network_iocs)),
        "anti_evasion_detected": anti_evasion_detected,
        "sandbox_score_raw": sandbox_score_raw,
    }
