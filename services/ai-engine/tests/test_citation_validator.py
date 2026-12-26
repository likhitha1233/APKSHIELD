"""
Definition-of-Done item: "Citation validator test passes (hallucinated
citation is provably dropped)."
"""
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.contracts import Finding, FindingSource, FindingSeverity
from app.citation_validator import ClassManifest, validate_citations, detect_embedded_string_only_findings


def _manifest() -> ClassManifest:
    m = ClassManifest()
    m.class_names = {
        "com.ultra.service.UltraAccessibilityService",
        "com.ultra.receivers.SMSBroadcastReceiver",
    }
    # Real Androguard extraction yields bare method NAMES (see stage2_decompile.py
    # docstring for why) -- the model still cites full readable signatures like
    # "onReceive(Context ctx, Intent intent)"; citation_validator extracts the
    # leading identifier before comparing.
    m.method_signatures_by_class = {
        "com.ultra.service.UltraAccessibilityService": {"onAccessibilityEvent"},
        "com.ultra.receivers.SMSBroadcastReceiver": {"onReceive"},
    }
    return m


def test_real_citation_is_kept():
    findings = [
        Finding(
            finding_id="f1", source=FindingSource.AI_STATIC, severity=FindingSeverity.CRITICAL,
            title="Accessibility Overlay Attack",
            class_name="com.ultra.service.UltraAccessibilityService",
            method_signature="onAccessibilityEvent(AccessibilityEvent event)",
            description="Registers overlay over banking windows.",
            evidence_weight=11.7,
        )
    ]
    result = validate_citations(findings, _manifest())
    assert len(result.validated_findings) == 1
    assert len(result.dropped_findings) == 0
    assert result.hallucinated_citations_filtered == 0
    assert result.validated_findings[0].citation_validated is True


def test_hallucinated_class_is_dropped():
    """The model cites a class that does not exist anywhere in the real
    Stage 2 manifest — this must be caught and dropped, not scored."""
    findings = [
        Finding(
            finding_id="f2", source=FindingSource.AI_STATIC, severity=FindingSeverity.CRITICAL,
            title="Invented Finding",
            class_name="com.ultra.service.ThisClassDoesNotExistAnywhere",
            method_signature="fakeMethod()",
            description="The model hallucinated this class entirely.",
            evidence_weight=11.7,
        )
    ]
    result = validate_citations(findings, _manifest())
    assert len(result.validated_findings) == 0
    assert len(result.dropped_findings) == 1
    assert result.hallucinated_citations_filtered == 1


def test_hallucinated_method_on_real_class_is_dropped():
    """Class name is real, but the cited method signature never existed on
    it — still a hallucination, must still be dropped."""
    findings = [
        Finding(
            finding_id="f3", source=FindingSource.AI_STATIC, severity=FindingSeverity.HIGH,
            title="Wrong Method",
            class_name="com.ultra.service.UltraAccessibilityService",
            method_signature="thisMethodWasNeverExtracted()",
            description="Real class, invented method.",
            evidence_weight=6.0,
        )
    ]
    result = validate_citations(findings, _manifest())
    assert len(result.validated_findings) == 0
    assert result.hallucinated_citations_filtered == 1


def test_mixed_batch_only_drops_the_bad_one():
    findings = [
        Finding(finding_id="good", source=FindingSource.AI_STATIC, severity=FindingSeverity.CRITICAL,
                title="Real", class_name="com.ultra.receivers.SMSBroadcastReceiver",
                method_signature="onReceive(Context ctx, Intent intent)",
                description="Real finding.", evidence_weight=11.7),
        Finding(finding_id="bad", source=FindingSource.AI_STATIC, severity=FindingSeverity.CRITICAL,
                title="Fake", class_name="com.does.not.Exist",
                method_signature="fake()", description="Hallucinated.", evidence_weight=11.7),
    ]
    result = validate_citations(findings, _manifest())
    assert len(result.validated_findings) == 1
    assert result.validated_findings[0].finding_id == "good"
    assert len(result.dropped_findings) == 1
    assert result.dropped_findings[0].finding_id == "bad"
    assert result.hallucinated_citations_filtered == 1


def test_embedded_string_only_finding_is_flagged_not_scored():
    """A finding whose class is real but which no Stage-2-observed API call
    corroborates must be flagged for review, not silently scored — this is
    the prompt-injection safety net for text embedded in string constants."""
    findings = [
        Finding(finding_id="stringy", source=FindingSource.AI_STATIC, severity=FindingSeverity.HIGH,
                title="Claimed behavior with no API backing",
                class_name="com.ultra.service.UltraAccessibilityService",
                method_signature="onAccessibilityEvent(AccessibilityEvent event)",
                description="Model claims malicious behavior but no matching API call was independently observed.",
                evidence_weight=6.0, citation_validated=True),
    ]
    # Stage 2 observed NO api calls confirming this class/method combo
    confirmed: set[tuple[str, str]] = set()
    flagged = detect_embedded_string_only_findings(findings, confirmed)
    assert flagged == ["stringy"]


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
