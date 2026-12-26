"""
Dry-run test for Stage 3 using a MOCKED Anthropic client response -- this
sandbox has no ANTHROPIC_API_KEY, so this proves the surrounding logic
(citation validation wiring, risk-registry scoring, response parsing) is
correct without making a real API call. Likhitha: run
test_stage3_live_smoke.py (create it analogously, gated behind an env var)
once you have a real key, to confirm the actual model call end-to-end.
"""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from unittest.mock import MagicMock
from app.stage2_decompile import Stage2Result, PrioritizedClass
from app.citation_validator import ClassManifest
from app.stage3_ai_analysis import run_stage3


def _fake_stage2_result() -> Stage2Result:
    manifest = ClassManifest()
    manifest.class_names = {
        "com.ultra.service.UltraAccessibilityService",
        "com.ultra.receivers.SMSBroadcastReceiver",
    }
    manifest.method_signatures_by_class = {
        "com.ultra.service.UltraAccessibilityService": {"onAccessibilityEvent"},
        "com.ultra.receivers.SMSBroadcastReceiver": {"onReceive"},
    }
    return Stage2Result(
        package_name="com.bankingapp.ultra",
        permissions=["android.permission.RECEIVE_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE"],
        apk_sha256="c2a1b3d4" * 8,
        total_classes=22,
        prioritized_classes=[
            PrioritizedClass(class_name="com.ultra.service.UltraAccessibilityService",
                              matched_apis=["Landroid/accessibilityservice/AccessibilityService;"],
                              risk_multiplier=1.3, risk_category="accessibility_abuse"),
            PrioritizedClass(class_name="com.ultra.receivers.SMSBroadcastReceiver",
                              matched_apis=["android.permission.RECEIVE_SMS"],
                              risk_multiplier=1.3, risk_category="sms_interception"),
        ],
        class_manifest=manifest,
        short_strings_inline={}, long_strings_inventory=[], extracted_ips=set(),
        decompilation_status="SUCCESS",
        jadx_source_by_class={
            "com.ultra.service.UltraAccessibilityService": "class UltraAccessibilityService { void onAccessibilityEvent() { /* overlay logic */ } }",
            "com.ultra.receivers.SMSBroadcastReceiver": "class SMSBroadcastReceiver { void onReceive() { /* OTP regex + POST */ } }",
        },
    )


def _mock_anthropic_client(tool_input: dict, input_tokens=12000, output_tokens=600):
    """Builds a MagicMock standing in for anthropic.Anthropic().messages.create()."""
    fake_tool_block = MagicMock()
    fake_tool_block.type = "tool_use"
    fake_tool_block.input = tool_input

    fake_response = MagicMock()
    fake_response.content = [fake_tool_block]
    fake_response.usage.input_tokens = input_tokens
    fake_response.usage.output_tokens = output_tokens

    client = MagicMock()
    client.messages.create.return_value = fake_response
    return client


def test_stage3_real_citations_score_correctly():
    """Mocked model returns two real, valid citations -- confirms scoring
    and citation validation wire together correctly end to end."""
    mock_payload = {
        "malware_family_assessment": "DogeRAT variant",
        "attack_chain_summary": "Overlay attack combined with OTP interception and exfiltration.",
        "obfuscation_detected": False,
        "natural_language_summary": "Critical banking trojan detected.",
        "findings": [
            {
                "severity": "CRITICAL", "title": "Accessibility Overlay Attack",
                "class_name": "com.ultra.service.UltraAccessibilityService",
                "method_signature": "onAccessibilityEvent(AccessibilityEvent event)",
                "description": "Renders overlay over banking windows.",
                "permissions_or_apis_touched": ["android.permission.BIND_ACCESSIBILITY_SERVICE"],
            },
            {
                "severity": "CRITICAL", "title": "OTP Interception Sink",
                "class_name": "com.ultra.receivers.SMSBroadcastReceiver",
                "method_signature": "onReceive(Context ctx, Intent intent)",
                "description": "Intercepts OTP SMS and exfiltrates.",
                "permissions_or_apis_touched": ["android.permission.RECEIVE_SMS"],
            },
        ],
    }
    client = _mock_anthropic_client(mock_payload)
    result = run_stage3(_fake_stage2_result(), client=client, provider="anthropic")

    assert result["hallucinated_citations_filtered"] == 0
    assert len(result["findings"]) == 2
    assert all(f.citation_validated for f in result["findings"])
    # 2 CRITICAL findings at base 9.0 * 1.3 registry multiplier = 11.7 each = 23.4 total
    assert result["ai_score_raw"] == 23.4
    assert result["malware_family_assessment"] == "DogeRAT variant"
    assert result["tokens_used_estimate"] == 12600


def test_stage3_hallucinated_citation_is_filtered_and_not_scored():
    """Mocked model invents a class that doesn't exist -- must be dropped,
    not scored, and counted in hallucinated_citations_filtered."""
    mock_payload = {
        "malware_family_assessment": None,
        "attack_chain_summary": "Model claims a finding in a nonexistent class.",
        "obfuscation_detected": False,
        "natural_language_summary": "Test case.",
        "findings": [
            {
                "severity": "CRITICAL", "title": "Invented",
                "class_name": "com.this.does.not.Exist",
                "method_signature": "fake()",
                "description": "Hallucinated finding.",
                "permissions_or_apis_touched": [],
            },
        ],
    }
    client = _mock_anthropic_client(mock_payload)
    result = run_stage3(_fake_stage2_result(), client=client, provider="anthropic")

    assert len(result["findings"]) == 0
    assert result["hallucinated_citations_filtered"] == 1
    assert result["ai_score_raw"] == 0.0  # nothing valid was left to score


def test_stage3_obfuscation_adds_flat_bonus():
    mock_payload = {
        "malware_family_assessment": "Possible GodFather variant (low confidence)",
        "attack_chain_summary": "Heavy obfuscation prevented full analysis.",
        "obfuscation_detected": True,
        "natural_language_summary": "Obfuscated sample, low confidence.",
        "findings": [],
    }
    client = _mock_anthropic_client(mock_payload)
    result = run_stage3(_fake_stage2_result(), client=client, provider="anthropic")
    assert result["obfuscation_detected"] is True
    assert result["ai_score_raw"] == 8.0  # flat obfuscation bonus, no findings


def test_stage3_no_prioritized_classes_short_circuits_cleanly():
    stage2 = _fake_stage2_result()
    stage2.prioritized_classes = []
    result = run_stage3(stage2, client=_mock_anthropic_client({}), provider="anthropic")
    assert result["ai_score_raw"] == 0.0
    assert result["classes_total_prioritized"] == 0


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
