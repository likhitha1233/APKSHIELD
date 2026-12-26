"""
Tests for previously untested orchestrator product code that needs no
network, Docker or device: Stage 6 report/IOC building, analyst-chat prompt
building and citation/confidence helpers (with a mocked LLM provider), and
basic app endpoints.
"""

import json
from types import SimpleNamespace

import pytest

from app import analyst_chat
from app.stage6_reporting import generate_ioc_export, generate_pdf_report


def _job(**overrides):
    base = dict(
        apk_filename="sample.apk",
        apk_sha256="a" * 64,
        source="ANALYST_UPLOAD",
        status="COMPLETED",
        incident_state="OPEN",
        risk_score={"total_score": 82.0, "severity": "CRITICAL", "ai_score": 60.0,
                    "sandbox_score": 22.0, "requires_manual_review": False,
                    "scoring_rationale": "CRITICAL: high AI score"},
        ai_result={
            "status": "SUCCESS",
            "malware_family_assessment": "DogeRAT variant",
            "hash_known": False,
            "decompilation_status": "SUCCESS",
            "classes_analyzed": 2,
            "classes_total_prioritized": 2,
            "obfuscation_detected": False,
            "analysis_duration_seconds": 12.5,
            "attack_chain_summary": "OTP interception and exfiltration.",
            "natural_language_summary": "Critical banking trojan.",
            "findings": [
                {"class_name": "com.evil.SmsReceiver", "method_signature": "onReceive()",
                 "severity": "CRITICAL", "description": "Intercepts SMS OTP."},
            ],
        },
        sandbox_result={
            "sandbox_status": "PARTIAL",
            "behaviours_predicted": 1,
            "behaviours_confirmed": 1,
            "anti_evasion_detected": False,
            "dwell_time_seconds": 30.0,
            "network_iocs": ["http://198.51.100.47/exfil"],
            "discrepancy_notes": ["Network capture unavailable."],
        },
    )
    base.update(overrides)
    return SimpleNamespace(**base)


FINDINGS = [
    {"finding_id": "f1", "source": "AI_STATIC", "severity": "CRITICAL",
     "title": "OTP Interception", "class_name": "com.evil.SmsReceiver",
     "method_signature": "onReceive()", "description": "Intercepts SMS OTP.",
     "evidence_weight": 11.7, "citation_validated": True,
     "corroborated_at_runtime": True},
    {"finding_id": "f2", "source": "AI_STATIC", "severity": "HIGH",
     "title": "Overlay", "class_name": "com.evil.Overlay", "method_signature": None,
     "description": "Draws over banking UI.", "evidence_weight": 6.0,
     "citation_validated": True, "corroborated_at_runtime": False},
]


class TestStage6Reporting:
    def test_generate_ioc_export_builds_expected_json(self, tmp_path, monkeypatch):
        monkeypatch.setenv("REPORT_STORAGE_PATH", str(tmp_path))
        job_id = "job-ioc-1"
        path = generate_ioc_export(job_id, _job())
        assert path == str(tmp_path / f"{job_id}_ioc.json")
        data = json.loads(open(path).read())
        assert data["job_id"] == job_id
        assert data["apk_sha256"] == "a" * 64
        assert data["severity"] == "CRITICAL"
        assert data["malware_family"] == "DogeRAT variant"
        assert data["network_iocs"] == ["http://198.51.100.47/exfil"]
        assert data["process_iocs"] == [{
            "class_name": "com.evil.SmsReceiver",
            "method_signature": "onReceive()",
            "severity": "CRITICAL",
            "description": "Intercepts SMS OTP.",
        }]

    def test_generate_ioc_export_without_results_uses_defaults(self, tmp_path, monkeypatch):
        monkeypatch.setenv("REPORT_STORAGE_PATH", str(tmp_path))
        job = _job(risk_score=None, ai_result=None, sandbox_result=None, apk_sha256=None)
        path = generate_ioc_export("job-ioc-2", job)
        data = json.loads(open(path).read())
        assert data["severity"] == "UNKNOWN"
        assert data["malware_family"] is None
        assert data["network_iocs"] == []
        assert data["process_iocs"] == []
        assert data["file_iocs"] == {"sha256": None}

    def test_generate_pdf_report_creates_pdf_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("REPORT_STORAGE_PATH", str(tmp_path))
        path = generate_pdf_report("job-pdf-1", _job())
        assert path == str(tmp_path / "job-pdf-1.pdf")
        with open(path, "rb") as f:
            head = f.read(5)
        assert head == b"%PDF-"

    def test_report_storage_dir_is_created_lazily(self, tmp_path, monkeypatch):
        target = tmp_path / "nested" / "reports"
        monkeypatch.setenv("REPORT_STORAGE_PATH", str(target))
        assert not target.exists()
        generate_ioc_export("job-ioc-3", _job())
        assert target.is_dir()


class TestAnalystChat:
    def test_build_evidence_context_includes_results_and_findings(self):
        context = analyst_chat.build_evidence_context(
            FINDINGS,
            ai_result={"status": "SUCCESS", "malware_family_assessment": "DogeRAT variant",
                       "attack_chain_summary": "chain", "natural_language_summary": "summary"},
            sandbox_result={"sandbox_status": "PARTIAL", "behaviours_confirmed": 1,
                            "behaviours_predicted": 2, "anti_evasion_detected": False},
        )
        assert "=== AI STATIC ANALYSIS ===" in context
        assert "=== SANDBOX DYNAMIC ANALYSIS ===" in context
        assert "[Finding 1 - ID: f1]" in context
        assert "DogeRAT variant" in context
        assert "Behaviors Confirmed: 1/2" in context

    def test_build_prompt_embeds_question_and_evidence(self):
        prompt = analyst_chat.build_prompt("Which finding steals OTP?", "EVIDENCE-BODY")
        assert "=== QUESTION ===" in prompt
        assert "Which finding steals OTP?" in prompt
        assert "=== EVIDENCE ===" in prompt
        assert "EVIDENCE-BODY" in prompt

    def test_extract_evidence_citations_finds_only_cited_ids(self):
        answer = "Finding [Finding ID: f1] is the OTP theft; f9 is not a real id."
        assert analyst_chat.extract_evidence_citations(answer, FINDINGS) == ["f1"]

    @pytest.mark.parametrize("cited,total,expected", [
        (0, 5, 0.0), (1, 5, 0.5), (2, 5, 0.5), (3, 5, 0.7), (4, 5, 1.0), (4, 10, 0.8),
    ])
    def test_calculate_confidence_score(self, cited, total, expected):
        assert analyst_chat.calculate_confidence_score(cited, total) == expected

    def test_analyst_chat_query_with_mocked_llm(self, monkeypatch):
        monkeypatch.setattr(analyst_chat, "_client_configured", lambda: True)
        seen = {}

        def fake_call(prompt):
            seen["prompt"] = prompt
            return "Finding [Finding ID: f1] shows OTP interception."

        monkeypatch.setattr(analyst_chat, "_call_llm", fake_call)
        result = analyst_chat.analyst_chat_query("What does f1 do?", FINDINGS)
        assert result["evidence_cited"] == ["f1"]
        assert result["confidence_score"] == 0.5
        assert "OTP interception" in result["answer"]
        assert "What does f1 do?" in seen["prompt"]
        assert "com.evil.SmsReceiver" in seen["prompt"]

    def test_analyst_chat_query_without_provider_is_not_configured(self, monkeypatch):
        monkeypatch.setattr(analyst_chat, "_client_configured", lambda: False)
        result = analyst_chat.analyst_chat_query("What does f1 do?", FINDINGS)
        assert result["evidence_cited"] == []
        assert result["confidence_score"] == 0.0
        assert "not configured" in result["answer"]

    def test_analyst_chat_query_without_evidence_returns_message(self, monkeypatch):
        monkeypatch.setattr(analyst_chat, "_client_configured", lambda: True)
        result = analyst_chat.analyst_chat_query("Any findings?", [])
        assert result["evidence_cited"] == []
        assert "No evidence" in result["answer"]


class TestAppEndpoints:
    def test_health_endpoint(self, client):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "healthy", "service": "orchestrator"}

    def test_get_unknown_job_returns_404(self, client):
        response = client.get("/api/v1/jobs/does-not-exist")
        assert response.status_code == 404
