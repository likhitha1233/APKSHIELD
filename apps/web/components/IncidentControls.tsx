"use client";

import { useState } from "react";
import { updateIncidentState } from "@/lib/api";
import type { IncidentState } from "@/lib/types";

// Mirrors the valid_transitions map in orchestrator/app/main.py exactly -
// duplicated here only so the UI can disable buttons for illegal
// transitions instead of round-tripping a 400 first. The backend remains
// the source of truth and re-validates on every request.
const VALID_TRANSITIONS: Record<IncidentState, IncidentState[]> = {
  OPEN: ["UNDER_REVIEW"],
  UNDER_REVIEW: ["ACTIONED", "OPEN"],
  ACTIONED: ["CLOSED", "UNDER_REVIEW"],
  CLOSED: [],
};

export function IncidentControls({
  jobId,
  incidentState,
  onChanged,
}: {
  jobId: string;
  incidentState: IncidentState;
  onChanged: (next: IncidentState) => void;
}) {
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function transitionTo(next: IncidentState) {
    setUpdating(true);
    setError(null);
    try {
      const result = await updateIncidentState(jobId, next);
      onChanged(result.incident_state);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Transition failed");
    } finally {
      setUpdating(false);
    }
  }

  const options = VALID_TRANSITIONS[incidentState];

  return (
    <div>
      <span className="badge" style={{ background: "rgba(79,140,255,0.15)", color: "var(--color-accent)" }}>
        {incidentState}
      </span>
      <div style={{ marginTop: 12, display: "flex", gap: 8 }}>
        {options.length === 0 && (
          <span style={{ color: "var(--color-muted)", fontSize: 13 }}>Terminal state</span>
        )}
        {options.map((next) => (
          <button
            key={next}
            className="secondary"
            disabled={updating}
            onClick={() => transitionTo(next)}
          >
            Move to {next}
          </button>
        ))}
      </div>
      {error && <div className="error-banner">{error}</div>}
    </div>
  );
}
