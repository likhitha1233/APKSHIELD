// Mirrors services/orchestrator/app/contracts.py. Keep these in sync by
// hand - there's no shared codegen between Python and TypeScript here, so
// any field added/renamed on the backend needs the same change made here.

export type JobStatus =
  | "QUEUED"
  | "STAGE_1_INGESTION"
  | "STAGE_2_DECOMPILATION"
  | "STAGE_3_AI_ANALYSIS"
  | "STAGE_4_SANDBOX"
  | "STAGE_5_SCORING"
  | "STAGE_6_REPORTING"
  | "COMPLETED"
  | "FAILED"
  | "ESCALATED_MANUAL_REVIEW";

export const PIPELINE_STAGES: { status: JobStatus; label: string }[] = [
  { status: "STAGE_1_INGESTION", label: "Ingestion" },
  { status: "STAGE_2_DECOMPILATION", label: "Decompilation" },
  { status: "STAGE_3_AI_ANALYSIS", label: "AI Analysis" },
  { status: "STAGE_4_SANDBOX", label: "Sandbox" },
  { status: "STAGE_5_SCORING", label: "Scoring" },
  { status: "STAGE_6_REPORTING", label: "Reporting" },
];

export type IncidentState = "OPEN" | "UNDER_REVIEW" | "ACTIONED" | "CLOSED";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type FindingSeverity = Severity | "INFO";
export type FindingSource = "AI_STATIC" | "SANDBOX_DYNAMIC";

export interface Finding {
  finding_id: string;
  source: FindingSource;
  severity: FindingSeverity;
  title: string;
  class_name?: string | null;
  method_signature?: string | null;
  description: string;
  evidence_weight: number;
  citation_validated: boolean;
  corroborated_at_runtime?: boolean | null;
}

export interface RiskScoreResult {
  job_id: string;
  ai_score: number;
  sandbox_score: number;
  total_score: number;
  severity: Severity;
  requires_manual_review: boolean;
  scoring_rationale: string;
}

export interface JobDetail {
  job_id: string;
  submitted_at: string;
  source: "ANALYST_UPLOAD" | "CUSTOMER_COMPLAINT_PORTAL" | "INTERBANK_API";
  apk_filename: string;
  apk_sha256: string | null;
  status: JobStatus;
  incident_state: IncidentState;
  ai_result: Record<string, unknown> | null;
  sandbox_result: Record<string, unknown> | null;
  risk_score: RiskScoreResult | null;
  report_pdf_url: string | null;
  ioc_export_json_url: string | null;
  findings: Finding[];
}

export interface WebSocketStatusMessage {
  status: JobStatus;
  stage: string;
  timestamp: string;
}

export interface AnalystChatResponse {
  answer: string;
  evidence_cited: string[];
  confidence_score: number;
}
