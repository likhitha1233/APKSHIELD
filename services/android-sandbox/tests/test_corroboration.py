"""
Unit tests for the pure corroboration logic (no device/Frida required).
This is the part of the rewritten sandbox that can be fully verified in
this environment; the real ADB/Frida integration (device_manager.py,
frida_runner.py) needs a real device or emulator to exercise end-to-end -
see android-sandbox/README.md.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.corroboration import build_sandbox_findings


def test_no_messages_no_predictions():
    result = build_sandbox_findings(frida_messages=[], ai_findings=[])
    assert result["findings"] == []
    assert result["behaviours_predicted"] == 0
    assert result["behaviours_confirmed"] == 0
    assert result["sandbox_score_raw"] == 0.0
    assert result["anti_evasion_detected"] is False


def test_confirms_predicted_sms_behaviour():
    ai_findings = [{
        "title": "Suspicious SMS receiver",
        "description": "App registers a broadcast receiver for incoming SMS, likely OTP interception",
    }]
    frida_messages = [{
        "type": "sms_interception",
        "severity": "CRITICAL",
        "class_name": "com.evil.SmsReceiver",
        "method_signature": "onReceive(Context, Intent)",
        "description": "SMS broadcast receiver registered",
        "evidence_weight": 11.7,
    }]

    result = build_sandbox_findings(frida_messages, ai_findings)

    assert result["behaviours_predicted"] == 1
    assert result["behaviours_confirmed"] == 1
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["source"] == "SANDBOX_DYNAMIC"
    assert finding["severity"] == "CRITICAL"
    assert finding["corroborated_at_runtime"] is True
    # 1 confirmed CRITICAL behaviour => 8.0 points per stage5_scoring's table
    assert result["sandbox_score_raw"] == 8.0


def test_anti_evasion_when_ai_predicted_but_nothing_observed():
    ai_findings = [{
        "title": "Accessibility overlay attack",
        "description": "Requests accessibility service permissions, consistent with overlay-based credential theft",
    }]
    result = build_sandbox_findings(frida_messages=[], ai_findings=ai_findings)

    assert result["behaviours_predicted"] == 1
    assert result["behaviours_confirmed"] == 0
    assert result["anti_evasion_detected"] is True
    # anti-evasion-only => +3 points, no confirmed findings
    assert result["sandbox_score_raw"] == 3.0


def test_score_caps_at_25():
    frida_messages = [
        {"type": "sms_interception", "severity": "CRITICAL", "description": "x", "evidence_weight": 8},
        {"type": "accessibility_overlay", "severity": "CRITICAL", "description": "x", "evidence_weight": 8},
        {"type": "network_exfiltration", "severity": "CRITICAL", "description": "x", "evidence_weight": 8},
        {"type": "network_exfiltration", "severity": "HIGH", "description": "x", "evidence_weight": 5},
    ]
    result = build_sandbox_findings(frida_messages, ai_findings=[])
    assert result["sandbox_score_raw"] == 25.0


def test_network_iocs_collected_and_deduped():
    frida_messages = [
        {"type": "network_exfiltration", "severity": "HIGH", "ioc": "http://evil.example/collect", "description": "x"},
        {"type": "network_exfiltration", "severity": "HIGH", "ioc": "http://evil.example/collect", "description": "x"},
    ]
    result = build_sandbox_findings(frida_messages, ai_findings=[])
    assert result["network_iocs"] == ["http://evil.example/collect"]


def test_unknown_hook_type_ignored():
    frida_messages = [{"type": "something_unrecognized", "severity": "HIGH"}]
    result = build_sandbox_findings(frida_messages, ai_findings=[])
    assert result["findings"] == []
