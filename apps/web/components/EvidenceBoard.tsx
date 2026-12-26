import type { Finding } from "@/lib/types";

function corroborationLabel(finding: Finding): string {
  if (finding.source === "SANDBOX_DYNAMIC") return "Observed at runtime";
  if (finding.corroborated_at_runtime === true) return "Confirmed by sandbox";
  if (finding.corroborated_at_runtime === false) return "Not confirmed by sandbox";
  return "Awaiting sandbox corroboration";
}

export function EvidenceBoard({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <p style={{ color: "var(--color-muted)" }}>No findings recorded yet.</p>;
  }

  const sorted = [...findings].sort((a, b) => b.evidence_weight - a.evidence_weight);

  return (
    <div>
      {sorted.map((finding) => (
        <div key={finding.finding_id} className="finding-card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>{finding.title}</strong>
            <span className={`badge ${finding.severity}`}>{finding.severity}</span>
          </div>
          <p style={{ margin: "8px 0" }}>{finding.description}</p>
          {finding.class_name && (
            <div className="meta">
              <code>{finding.class_name}</code>
              {finding.method_signature && <code>#{finding.method_signature}</code>}
            </div>
          )}
          <div className="meta">
            {finding.source === "AI_STATIC" ? "Static analysis" : "Sandbox dynamic"} · Evidence
            weight {finding.evidence_weight.toFixed(1)} · {corroborationLabel(finding)}
          </div>
        </div>
      ))}
    </div>
  );
}
