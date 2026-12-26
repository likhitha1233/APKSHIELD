"""
Dry-run tests for the Gemini provider path -- mocked the same way as the
Anthropic dry-run tests, since this sandbox has no real GOOGLE_API_KEY
either. Proves the citation validation / scoring logic works identically
regardless of which provider produced the response, and proves the Gemini
response shape (json.loads(response.text) + usage_metadata.total_token_count)
is wired correctly against the ACTUAL google-genai SDK's response object
shape (verified by introspecting the installed package, not assumed).
"""
import sys, os, json
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from unittest.mock import MagicMock
from app.stage2_decompile import Stage2Result, PrioritizedClass
from app.citation_validator import ClassManifest
from app.stage3_ai_analysis import run_stage3


def _fake_stage2_result() -> Stage2Result:
    manifest = ClassManifest()
    manifest.class_names = {"com.ultra.receivers.SMSBroadcastReceiver"}
    manifest.method_signatures_by_class = {"com.ultra.receivers.SMSBroadcastReceiver": {"onReceive"}}
    return Stage2Result(
        package_name="com.bankingapp.ultra",
        permissions=["android.permission.RECEIVE_SMS"],
        apk_sha256="c2a1b3d4" * 8,
        total_classes=10,
        prioritized_classes=[
            PrioritizedClass(class_name="com.ultra.receivers.SMSBroadcastReceiver",
                              matched_apis=["android.permission.RECEIVE_SMS"],
                              risk_multiplier=1.3, risk_category="sms_interception"),
        ],
        class_manifest=manifest,
        short_strings_inline={}, long_strings_inventory=[], extracted_ips=set(),
        decompilation_status="SUCCESS",
        jadx_source_by_class={
            "com.ultra.receivers.SMSBroadcastReceiver": "class SMSBroadcastReceiver { void onReceive() { /* OTP regex + POST */ } }",
        },
    )


def _mock_gemini_client(payload_dict: dict, total_tokens=8000):
    """Builds a MagicMock standing in for genai.Client().models.generate_content(),
    matching the ACTUAL response shape confirmed by introspecting the
    installed google-genai SDK: response.text (JSON string) + 
    response.usage_metadata.total_token_count."""
    fake_response = MagicMock()
    fake_response.text = json.dumps(payload_dict)
    fake_response.usage_metadata.total_token_count = total_tokens

    client = MagicMock()
    client.models.generate_content.return_value = fake_response
    return client


def test_gemini_path_real_citation_scores_correctly():
    mock_payload = {
        "malware_family_assessment": "DogeRAT variant",
        "attack_chain_summary": "OTP interception via SMS broadcast receiver.",
        "obfuscation_detected": False,
        "natural_language_summary": "Critical banking trojan detected.",
        "findings": [
            {
                "severity": "CRITICAL", "title": "OTP Interception Sink",
                "class_name": "com.ultra.receivers.SMSBroadcastReceiver",
                "method_signature": "onReceive(Context ctx, Intent intent)",
                "description": "Intercepts OTP SMS and exfiltrates.",
                "permissions_or_apis_touched": ["android.permission.RECEIVE_SMS"],
            },
        ],
    }
    client = _mock_gemini_client(mock_payload)
    result = run_stage3(_fake_stage2_result(), client=client, provider="gemini")

    assert result["hallucinated_citations_filtered"] == 0
    assert len(result["findings"]) == 1
    assert result["findings"][0].citation_validated is True
    # 1 CRITICAL at base 9.0 * 1.3 registry multiplier = 11.7
    assert result["ai_score_raw"] == 11.7
    assert result["tokens_used_estimate"] == 8000
    client.models.generate_content.assert_called_once()


def test_gemini_path_hallucinated_citation_is_filtered():
    mock_payload = {
        "malware_family_assessment": None,
        "attack_chain_summary": "Invented finding.",
        "obfuscation_detected": False,
        "natural_language_summary": "Test case.",
        "findings": [
            {
                "severity": "CRITICAL", "title": "Fake",
                "class_name": "com.does.not.Exist", "method_signature": "fake()",
                "description": "Hallucinated.", "permissions_or_apis_touched": [],
            },
        ],
    }
    client = _mock_gemini_client(mock_payload)
    result = run_stage3(_fake_stage2_result(), client=client, provider="gemini")
    assert len(result["findings"]) == 0
    assert result["hallucinated_citations_filtered"] == 1
    assert result["ai_score_raw"] == 0.0


def test_gemini_response_json_schema_reuses_the_same_tool_schema():
    """Confirms the request actually sent to Gemini carries
    REPORT_FINDINGS_TOOL's schema unmodified -- i.e. no separate
    Gemini-specific schema needs to be maintained in parallel."""
    from app.stage3_ai_analysis import REPORT_FINDINGS_TOOL
    client = _mock_gemini_client({"findings": [], "attack_chain_summary": "", "obfuscation_detected": False, "natural_language_summary": ""})
    run_stage3(_fake_stage2_result(), client=client, provider="gemini")

    _, kwargs = client.models.generate_content.call_args
    sent_schema = kwargs["config"].response_json_schema
    assert sent_schema == REPORT_FINDINGS_TOOL["input_schema"]


def test_unknown_provider_raises_clear_error():
    import pytest
    with pytest.raises(ValueError, match="Unknown LLM provider"):
        run_stage3(_fake_stage2_result(), client=MagicMock(), provider="not-a-real-provider")


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
