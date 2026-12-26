"use client";

import { useState } from "react";
import { askAnalyst } from "@/lib/api";
import type { AnalystChatResponse } from "@/lib/types";

interface ChatEntry {
  question: string;
  response: AnalystChatResponse;
}

export function AnalystChat({ jobId }: { jobId: string }) {
  const [question, setQuestion] = useState("");
  const [entries, setEntries] = useState<ChatEntry[]>([]);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleAsk(e: React.FormEvent) {
    e.preventDefault();
    const q = question.trim();
    if (!q) return;

    setAsking(true);
    setError(null);
    try {
      const response = await askAnalyst(jobId, q);
      setEntries((prev) => [...prev, { question: q, response }]);
      setQuestion("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Chat request failed");
    } finally {
      setAsking(false);
    }
  }

  return (
    <div>
      {entries.length === 0 && (
        <p style={{ color: "var(--color-muted)", fontSize: 14 }}>
          Ask about this job&apos;s findings. Answers are grounded only in
          stored evidence for this job.
        </p>
      )}
      {entries.map((entry, i) => (
        <div key={i} className="chat-message">
          <div className="question">{entry.question}</div>
          <div>{entry.response.answer}</div>
          <div className="confidence">
            Confidence: {(entry.response.confidence_score * 100).toFixed(0)}%
            {entry.response.evidence_cited.length > 0 &&
              ` · Cites: ${entry.response.evidence_cited.join(", ")}`}
          </div>
        </div>
      ))}
      <form onSubmit={handleAsk} style={{ marginTop: 16, display: "flex", gap: 8 }}>
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="e.g. What runtime behaviour confirmed the SMS interception finding?"
          disabled={asking}
        />
        <button type="submit" disabled={asking || !question.trim()}>
          {asking ? "Asking..." : "Ask"}
        </button>
      </form>
      {error && <div className="error-banner">{error}</div>}
    </div>
  );
}
