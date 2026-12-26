"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { submitApk } from "@/lib/api";

export default function HomePage() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;

    setSubmitting(true);
    setError(null);
    try {
      const result = await submitApk(file, "ANALYST_UPLOAD");
      router.push(`/jobs/${result.job_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
      setSubmitting(false);
    }
  }

  return (
    <div>
      <div className="panel">
        <h2>Submit an APK for analysis</h2>
        <form onSubmit={handleSubmit}>
          <input
            type="file"
            accept=".apk"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            disabled={submitting}
          />
          <div style={{ marginTop: 16 }}>
            <button type="submit" disabled={!file || submitting}>
              {submitting ? "Uploading..." : "Analyze APK"}
            </button>
          </div>
        </form>
        {error && <div className="error-banner">{error}</div>}
      </div>
      <div className="panel">
        <h2>About</h2>
        <p style={{ color: "var(--color-muted)", fontSize: 14 }}>
          Upload a suspicious APK to run it through the full six-stage
          pipeline: ingestion, decompilation, AI static analysis, sandbox
          dynamic corroboration, risk scoring, and reporting. You&apos;ll be
          taken to a live view of the job as it progresses.
        </p>
      </div>
    </div>
  );
}
