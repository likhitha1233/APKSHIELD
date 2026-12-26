import type { AnalystChatResponse, IncidentState, JobDetail } from "./types";

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = body.detail ?? detail;
    } catch {
      // response wasn't JSON - keep statusText
    }
    throw new Error(`API error (${response.status}): ${detail}`);
  }
  return response.json() as Promise<T>;
}

export async function submitApk(
  file: File,
  source: "ANALYST_UPLOAD" | "CUSTOMER_COMPLAINT_PORTAL" | "INTERBANK_API" = "ANALYST_UPLOAD"
): Promise<{ job_id: string; status: string }> {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("source", source);

  const response = await fetch(`${API_URL}/api/v1/submit`, {
    method: "POST",
    body: formData,
  });
  return handleResponse(response);
}

export async function getJob(jobId: string): Promise<JobDetail> {
  const response = await fetch(`${API_URL}/api/v1/jobs/${jobId}`, {
    cache: "no-store",
  });
  return handleResponse(response);
}

export async function updateIncidentState(
  jobId: string,
  newState: IncidentState
): Promise<{ job_id: string; incident_state: IncidentState }> {
  // NOTE: the orchestrator route takes a JSON body { "new_state": "..." },
  // not a query param - see the fixed IncidentStateUpdateRequest model in
  // orchestrator/app/main.py. The originally delivered endpoint took a bare
  // `new_state: str` function parameter, which FastAPI would have bound as
  // a required query string instead, so posting JSON here would have 422'd
  // against the unfixed backend.
  const response = await fetch(`${API_URL}/api/v1/jobs/${jobId}/incident-state`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ new_state: newState }),
  });
  return handleResponse(response);
}

export async function askAnalyst(
  jobId: string,
  question: string
): Promise<AnalystChatResponse> {
  // job_id is now a path param, matching every other job-scoped endpoint
  // (see the FIX note on the analyst_chat route in orchestrator/app/main.py).
  const response = await fetch(
    `${API_URL}/api/v1/jobs/${encodeURIComponent(jobId)}/analyst-chat`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question }),
    }
  );
  return handleResponse(response);
}

export function reportUrl(path: string): string {
  return `${API_URL}${path}`;
}
