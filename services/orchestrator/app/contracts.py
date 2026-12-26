"""
APKShield — Frozen Integration Contract (v1)
=============================================
This file is the ONLY interface between the AI Engine (Part A) and the
Orchestrator (Part B). Both services keep a byte-identical copy.

RULE: no renamed fields, no changed types, no removed fields without both
humans agreeing first. Additive optional fields with defaults are safe.
"""

from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import List, Optional, Literal
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "CRITICAL"   # total score 70-100
    HIGH = "HIGH"           # 40-69
    MEDIUM = "MEDIUM"       # 20-39 — human-review trigger, always
    LOW = "LOW"             # 0-19


class FindingSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingSource(str, Enum):
    AI_STATIC = "AI_STATIC"              # Stage 3 (Part A produces these)
    SANDBOX_DYNAMIC = "SANDBOX_DYNAMIC"  # Stage 4 (you produce these)


class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    STAGE_1_INGESTION = "STAGE_1_INGESTION"
    STAGE_2_DECOMPILATION = "STAGE_2_DECOMPILATION"
    STAGE_3_AI_ANALYSIS = "STAGE_3_AI_ANALYSIS"
    STAGE_4_SANDBOX = "STAGE_4_SANDBOX"
    STAGE_5_SCORING = "STAGE_5_SCORING"
    STAGE_6_REPORTING = "STAGE_6_REPORTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ESCALATED_MANUAL_REVIEW = "ESCALATED_MANUAL_REVIEW"


class IncidentState(str, Enum):
    OPEN = "OPEN"
    UNDER_REVIEW = "UNDER_REVIEW"
    ACTIONED = "ACTIONED"
    CLOSED = "CLOSED"


class DecompilationStatus(str, Enum):
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class AIStageStatus(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    ESCALATED = "ESCALATED"


class SandboxStatus(str, Enum):
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    SKIPPED = "SKIPPED"
    FAILED = "FAILED"


# ---------------------------------------------------------------------------
# Shared building block — used by both AI findings (Stage 3) and sandbox
# findings (Stage 4) so they compose consistently downstream
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    finding_id: str
    source: FindingSource
    severity: FindingSeverity
    title: str
    class_name: Optional[str] = None
    method_signature: Optional[str] = None
    description: str
    evidence_weight: float = Field(ge=0)
    citation_validated: bool = False
    corroborated_at_runtime: Optional[bool] = None  # YOU fill this in during Stage 4/5


# ---------------------------------------------------------------------------
# You -> AI Engine: request envelope (you call her)
# ---------------------------------------------------------------------------

class AnalyzeRequest(BaseModel):
    job_id: str                       # YOU generate this — she never invents her own
    apk_storage_path: str             # path she can read (shared volume mount)
    callback_url: str                 # she POSTs AIEngineResult here on completion
    submitted_source: Literal[
        "ANALYST_UPLOAD", "CUSTOMER_COMPLAINT_PORTAL", "INTERBANK_API"
    ] = "ANALYST_UPLOAD"


class AnalyzeAccepted(BaseModel):
    job_id: str
    accepted: bool = True


# ---------------------------------------------------------------------------
# AI Engine -> You: Stage 1-3 result — THE core interface. She produces this,
# you consume it.
# ---------------------------------------------------------------------------

class AIEngineResult(BaseModel):
    job_id: str
    apk_sha256: str
    status: AIStageStatus
    hash_known: bool
    decompilation_status: DecompilationStatus
    classes_analyzed: int
    classes_total_prioritized: int
    tokens_used_estimate: int
    malware_family_assessment: Optional[str] = None
    attack_chain_summary: str
    findings: List[Finding] = Field(default_factory=list)
    ai_score_raw: float = Field(ge=0, le=75)
    obfuscation_detected: bool = False
    obfuscation_risk_flag: bool = False
    prompt_injection_flags: List[str] = Field(default_factory=list)
    hallucinated_citations_filtered: int = 0
    analysis_duration_seconds: float
    natural_language_summary: str
    error_message: Optional[str] = None


# ---------------------------------------------------------------------------
# Stage 4 result — YOU produce this from your sandbox
# ---------------------------------------------------------------------------

class SandboxResult(BaseModel):
    job_id: str
    sandbox_status: SandboxStatus
    behaviours_predicted: int
    behaviours_confirmed: int
    findings: List[Finding] = Field(default_factory=list)
    network_iocs: List[str] = Field(default_factory=list)
    anti_evasion_detected: bool = False
    dwell_time_seconds: float
    sandbox_score_raw: float = Field(ge=0, le=25)
    discrepancy_notes: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Stage 5 consolidated score — YOU produce this
# ---------------------------------------------------------------------------

class RiskScoreResult(BaseModel):
    job_id: str
    ai_score: float
    sandbox_score: float
    total_score: float = Field(ge=0, le=100)
    severity: Severity
    requires_manual_review: bool
    scoring_rationale: str


# ---------------------------------------------------------------------------
# Final persisted job record — YOU own this row in Postgres, 100%
# ---------------------------------------------------------------------------

class AnalysisJob(BaseModel):
    job_id: str
    submitted_at: datetime
    source: Literal["ANALYST_UPLOAD", "CUSTOMER_COMPLAINT_PORTAL", "INTERBANK_API"]
    apk_filename: str
    apk_sha256: Optional[str] = None
    status: JobStatus
    incident_state: IncidentState
    ai_result: Optional[AIEngineResult] = None
    sandbox_result: Optional[SandboxResult] = None
    risk_score: Optional[RiskScoreResult] = None
    report_pdf_url: Optional[str] = None
    ioc_export_json_url: Optional[str] = None
    alert_webhook_sent: bool = False
    alert_escalated: bool = False
