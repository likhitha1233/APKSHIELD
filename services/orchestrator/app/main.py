"""
FastAPI main application for the orchestrator.
Handles HTTP endpoints, WebSocket connections, and job submission.
"""

from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, BackgroundTasks, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional
import os
import shutil
from pathlib import Path
from datetime import datetime


class IncidentStateUpdateRequest(BaseModel):
    """
    FIX: `new_state` was previously a bare function parameter, which FastAPI
    binds as a required QUERY parameter (?new_state=...) rather than a JSON
    body field, since there's no Pydantic model and no request body type on
    the route. Any frontend posting `{"new_state": "..."}` as JSON would get
    a 422 "field required" error. A real request body model.
    """
    new_state: str


class AnalystChatRequest(BaseModel):
    """Same fix as above, for the analyst-chat endpoint's `question` field."""
    question: str

from .database import get_db, init_db
from .models import AnalysisJob, Finding, AnalystChatMessage
from .contracts import (
    AnalyzeRequest, AnalyzeAccepted, AIEngineResult, 
    JobStatus, IncidentState, FindingSource, FindingSeverity
)
from .celery_app import celery_app
from .tasks import submit_to_ai_engine, process_sandbox_result, process_ai_callback
from .websocket_manager import manager
from .stage5_scoring import calculate_risk_score
from .stage6_reporting import generate_pdf_report, generate_ioc_export
from .analyst_chat import analyst_chat_query
from .config import apk_storage_path, report_storage_path

app = FastAPI(title="APKShield Orchestrator", version="1.0.0")

# CORS middleware for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Storage paths come from environment variables (APK_STORAGE_PATH,
# REPORT_STORAGE_PATH) and default to a per-user temp directory. Directories
# are created lazily at startup / first use, never at import time, so
# `import app.main` works as a normal user.
app.mount(
    "/reports",
    StaticFiles(directory=str(report_storage_path()), check_dir=False),
    name="reports",
)


@app.on_event("startup")
async def startup_event():
    """Initialize database and storage directories on startup."""
    init_db()
    apk_storage_path().mkdir(parents=True, exist_ok=True)
    report_storage_path().mkdir(parents=True, exist_ok=True)


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy", "service": "orchestrator"}


@app.post("/internal/v1/callback")
async def ai_callback(
    result: AIEngineResult,
    db: Session = Depends(get_db)
):
    """
    Callback endpoint for AI Engine to send results.
    This transitions the job to STAGE_4_SANDBOX and dispatches the sandbox task.

    FIX: this endpoint used to duplicate the exact same status-transition
    logic that already lives in tasks.process_ai_callback() (used by the
    reaper's polling fallback path), but with two divergences that had
    silently drifted apart from the tasks.py version:
      1. It set job.status directly without updating stage_entered_at, so
         the reaper's "how long has this job been stuck in STAGE_3" check
         (which relies on stage_entered_at) never got reset for jobs that
         arrived via this - the *primary* - callback path. Only jobs that
         happened to go through the reaper's own poll got it right.
      2. It broadcast the WebSocket event manually instead of going through
         the same helper tasks.py uses, so if that broadcast logic ever
         changed again the two paths would drift again.
    Simplest fix: there should be exactly one implementation of "an AI
    result arrived, advance the job" - call it here instead of copy-pasting.
    """
    job = db.query(AnalysisJob).filter(AnalysisJob.job_id == result.job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail=f"Job {result.job_id} not found")

    # Use the single shared implementation (tasks.py) so this path and the
    # reaper's fallback path can never drift apart again.
    process_ai_callback(result)

    return {"status": "accepted"}


@app.post("/api/v1/submit")
async def submit_apk(
    file: UploadFile = File(...),
    source: str = "ANALYST_UPLOAD",
    db: Session = Depends(get_db)
):
    """
    Submit an APK for analysis.
    Creates a job record, stores the APK, and dispatches to AI Engine.
    """
    # Validate source
    if source not in ["ANALYST_UPLOAD", "CUSTOMER_COMPLAINT_PORTAL", "INTERBANK_API"]:
        raise HTTPException(status_code=400, detail="Invalid source")
    
    # Generate job ID
    from .models import AnalysisJob
    import uuid
    job_id = str(uuid.uuid4())
    
    # Store APK (storage directory is created on first use)
    apk_dir = apk_storage_path()
    apk_dir.mkdir(parents=True, exist_ok=True)
    apk_path = apk_dir / f"{job_id}.apk"
    with apk_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    
    # Create job record
    job = AnalysisJob(
        job_id=job_id,
        source=source,
        apk_filename=file.filename,
        status=JobStatus.QUEUED,
        incident_state=IncidentState.OPEN
    )
    db.add(job)
    db.commit()
    
    # Dispatch to AI Engine
    ai_engine_url = os.getenv("AI_ENGINE_URL", "http://ai-engine:8001")
    callback_url = os.getenv("AI_ENGINE_CALLBACK_URL", "http://orchestrator:8000/internal/v1/callback")
    
    submit_to_ai_engine.delay(
        job_id=job_id,
        apk_path=str(apk_path),
        ai_engine_url=ai_engine_url,
        callback_url=callback_url,
        source=source
    )
    
    return {"job_id": job_id, "status": "QUEUED"}


@app.get("/api/v1/jobs/{job_id}")
async def get_job(job_id: str, db: Session = Depends(get_db)):
    """Get job status and results."""
    job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    
    findings = db.query(Finding).filter(Finding.job_id == job_id).all()
    
    return {
        "job_id": job.job_id,
        "submitted_at": job.submitted_at.isoformat(),
        "source": job.source,
        "apk_filename": job.apk_filename,
        "apk_sha256": job.apk_sha256,
        "status": job.status,
        "incident_state": job.incident_state,
        "ai_result": job.ai_result,
        "sandbox_result": job.sandbox_result,
        "risk_score": job.risk_score,
        "report_pdf_url": job.report_pdf_url,
        "ioc_export_json_url": job.ioc_export_json_url,
        "findings": [
            {
                "finding_id": f.finding_id,
                "source": f.source,
                "severity": f.severity,
                "title": f.title,
                "class_name": f.class_name,
                "method_signature": f.method_signature,
                "description": f.description,
                "evidence_weight": f.evidence_weight,
                "citation_validated": f.citation_validated,
                "corroborated_at_runtime": f.corroborated_at_runtime
            }
            for f in findings
        ]
    }


@app.post("/api/v1/jobs/{job_id}/incident-state")
async def update_incident_state(
    job_id: str,
    body: IncidentStateUpdateRequest,
    db: Session = Depends(get_db)
):
    """Manually update incident state (for analyst workflow)."""
    new_state = body.new_state
    job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    
    valid_transitions = {
        "OPEN": ["UNDER_REVIEW"],
        "UNDER_REVIEW": ["ACTIONED", "OPEN"],
        "ACTIONED": ["CLOSED", "UNDER_REVIEW"],
        "CLOSED": []  # Terminal state
    }
    
    if new_state not in valid_transitions.get(job.incident_state, []):
        raise HTTPException(
            status_code=400, 
            detail=f"Invalid transition from {job.incident_state} to {new_state}"
        )
    
    job.incident_state = new_state
    
    # Update timestamp
    if new_state == "UNDER_REVIEW":
        job.incident_under_review_at = datetime.utcnow()
    elif new_state == "ACTIONED":
        job.incident_actioned_at = datetime.utcnow()
    elif new_state == "CLOSED":
        job.incident_closed_at = datetime.utcnow()
    
    db.commit()
    
    return {"job_id": job_id, "incident_state": new_state}


def _serialize_finding(f: Finding) -> dict:
    """
    FIX: the original code did `f.__dict__` on a SQLAlchemy ORM instance,
    which includes the internal `_sa_instance_state` key alongside the real
    columns. It happened not to crash anything downstream (consumers used
    `.get(...)`), but it leaked ORM internals into the AI-analyst context
    and any place that dict got serialized. Return a clean, explicit dict
    instead.
    """
    return {
        "finding_id": f.finding_id,
        "source": f.source,
        "severity": f.severity,
        "title": f.title,
        "class_name": f.class_name,
        "method_signature": f.method_signature,
        "description": f.description,
        "evidence_weight": f.evidence_weight,
        "citation_validated": f.citation_validated,
        "corroborated_at_runtime": f.corroborated_at_runtime,
    }


@app.post("/api/v1/jobs/{job_id}/analyst-chat")
async def analyst_chat(
    job_id: str,
    body: AnalystChatRequest,
    db: Session = Depends(get_db)
):
    """
    Evidence-grounded AI analyst chat.
    Answers questions only from stored findings for the given job.

    FIX: was /api/v1/analyst-chat?job_id=... (a query param) while every
    other job-scoped endpoint nests job_id in the path
    (/api/v1/jobs/{job_id}/...). Functionally this worked - FastAPI
    correctly bound job_id as a query param and the frontend matched it -
    but it's an inconsistent REST surface. Moved to match the rest of the
    API; updated api.ts to match.
    """
    question = body.question
    job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    
    findings = db.query(Finding).filter(Finding.job_id == job_id).all()
    
    if not findings:
        return {
            "answer": "No findings are available for this job. I cannot provide evidence-grounded analysis without stored evidence.",
            "evidence_cited": [],
            "confidence_score": 0.0
        }
    
    # Call the analyst chat function
    result = analyst_chat_query(
        question=question,
        findings=[_serialize_finding(f) for f in findings],
        ai_result=job.ai_result,
        sandbox_result=job.sandbox_result
    )
    
    # Store the conversation
    chat_message = AnalystChatMessage(
        job_id=job_id,
        question=question,
        answer=result["answer"],
        evidence_cited=result.get("evidence_cited", []),
        confidence_score=result.get("confidence_score", 0.0)
    )
    db.add(chat_message)
    db.commit()
    
    return result


@app.websocket("/ws/jobs/{job_id}")
async def websocket_endpoint(websocket: WebSocket, job_id: str):
    """WebSocket endpoint for real-time job status updates."""
    await manager.connect(websocket, job_id)
    try:
        while True:
            # Keep connection alive and handle any client messages
            data = await websocket.receive_text()
            # Echo back or handle client messages if needed
    except WebSocketDisconnect:
        manager.disconnect(websocket, job_id)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
