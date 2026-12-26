import type { RiskScoreResult } from "@/lib/types";

const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: "var(--color-critical)",
  HIGH: "var(--color-high)",
  MEDIUM: "var(--color-medium)",
  LOW: "var(--color-low)",
};

export function RiskGauge({ riskScore }: { riskScore: RiskScoreResult }) {
  const color = SEVERITY_COLOR[riskScore.severity] ?? "var(--color-muted)";
  const pct = Math.max(0, Math.min(100, riskScore.total_score));

  return (
    <div className="gauge-wrap">
      <svg width="120" height="120" viewBox="0 0 120 120">
        <circle
          cx="60"
          cy="60"
          r="52"
          fill="none"
          stroke="var(--color-border)"
          strokeWidth="12"
        />
        <circle
          cx="60"
          cy="60"
          r="52"
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeDasharray={`${(pct / 100) * 2 * Math.PI * 52} ${2 * Math.PI * 52}`}
          strokeLinecap="round"
          transform="rotate(-90 60 60)"
        />
        <text
          x="60"
          y="56"
          textAnchor="middle"
          fontSize="28"
          fontWeight="700"
          fill="var(--color-text)"
        >
          {Math.round(riskScore.total_score)}
        </text>
        <text x="60" y="76" textAnchor="middle" fontSize="11" fill="var(--color-muted)">
          / 100
        </text>
      </svg>
      <div>
        <span className={`badge ${riskScore.severity}`}>{riskScore.severity}</span>
        <p style={{ color: "var(--color-muted)", fontSize: 13, marginTop: 10 }}>
          {riskScore.scoring_rationale}
        </p>
        {riskScore.requires_manual_review && (
          <p style={{ color: "var(--color-medium)", fontSize: 13, fontWeight: 600 }}>
            Flagged for manual review
          </p>
        )}
      </div>
    </div>
  );
}
