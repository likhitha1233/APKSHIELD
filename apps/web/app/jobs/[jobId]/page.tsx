"use client";

import { useEffect, useState, useCallback } from "react";
import { getJob, reportUrl } from "@/lib/api";
import { useJobSocket } from "@/lib/useJobSocket";
import type { IncidentState, JobDetail, JobStatus } from "@/lib/types";
import { PipelineStages } from "@/components/PipelineStages";
import { RiskGauge } from "@/components/RiskGauge";
import { EvidenceBoard } from "@/components/EvidenceBoard";
import { AnalystChat } from "@/components/AnalystChat";
import { IncidentControls } from "@/components/IncidentControls";

const TERMINAL_STATUSES: JobStatus[] = ["COMPLETED", "FAILED", "ESCALATED_MANUAL_REVIEW"];

export default function JobDetailPage({ params }: { params: { jobId: string } }) {
  const { jobId } = params;
  const [job, setJob] = useState<JobDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { latest, connected } = useJobSocket(jobId);

  const refresh = useCallback(async () => {
    try {
      const data = await getJob(jobId);
      setJob(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load job");
    }
  }, [jobId]);

  // Initial load.
  useEffect(() => {
    refresh();
  }, [refresh]);

  // Every WebSocket status-transition event triggers a re-fetch of the
  // full job record - the socket carries the lightweight stage-transition
  // event (Section 3.1), not the full findings/score payload, so we always
  // go back to the REST endpoint for the actual data once something
  // changes upstream.
  useEffect(() => {
    if (!latest) return;
    refresh();
  }, [latest, refresh]);

  if (error) {
    return <div className="error-banner">{error}</div>;
  }

  if (!job) {
    return <p style={{ color: "var(--color-muted)" }}>Loading job...</p>;
  }

  const status = latest?.status ?? job.status;
  const isTerminal = TERMINAL_STATUSES.includes(status);

  return (
    <div>
      <div className="panel">
        <h2>Job {job.job_id.slice(0, 8)}</h2>
        <p style={{ color: "var(--color-muted)", fontSize: 13 }}>
          {job.apk_filename} · submitted {new Date(job.submitted_at).toLocaleString()} ·{" "}
          {connected ? "live" : "reconnecting..."}
        </p>
        <PipelineStages status={status} />
        {status === "FAILED" && (
          <div className="error-banner" style={{ marginTop: 16 }}>
            This job failed during processing. Check the incident record for
            details, or resubmit the APK.
          </div>
        )}
      </div>

      {job.risk_score && (
        <div className="panel">
          <h2>Risk Score</h2>
          <RiskGauge riskScore={job.risk_score} />
        </div>
      )}

      <div className="panel">
        <h2>Incident State</h2>
        <IncidentControls
          jobId={job.job_id}
          incidentState={job.incident_state}
          onChanged={(next: IncidentState) =>
            setJob((prev) => (prev ? { ...prev, incident_state: next } : prev))
          }
        />
      </div>

      <div className="panel">
        <h2>Evidence</h2>
        <EvidenceBoard findings={job.findings} />
      </div>

      {isTerminal && (job.report_pdf_url || job.ioc_export_json_url) && (
        <div className="panel">
          <h2>Reports</h2>
          <div style={{ display: "flex", gap: 12 }}>
            {job.report_pdf_url && (
              <a href={reportUrl(job.report_pdf_url)} target="_blank" rel="noreferrer">
                PDF Report
              </a>
            )}
            {job.ioc_export_json_url && (
              <a href={reportUrl(job.ioc_export_json_url)} target="_blank" rel="noreferrer">
                IOC Export (JSON)
              </a>
            )}
          </div>
        </div>
      )}

      <div className="panel">
        <h2>AI Analyst</h2>
        <AnalystChat jobId={job.job_id} />
      </div>
    </div>
  );
}
