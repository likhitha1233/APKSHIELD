"""
Celery tasks for the orchestrator pipeline.
Handles job dispatch, AI Engine communication, sandbox processing, and SLA escalation.
"""

import asyncio
import os
import requests
from datetime import datetime, timedelta
from celery import current_task
from sqlalchemy.orm import Session
from typing import Optional

from .celery_app import celery_app
from .database import SessionLocal
from .models import AnalysisJob, Finding
from .contracts import (
    AnalyzeRequest, AnalyzeAccepted, AIEngineResult,
    JobStatus, IncidentState, FindingSource, FindingSeverity
)
from .websocket_manager import manager
from .stage5_scoring import calculate_risk_score
from .stage6_reporting import generate_pdf_report, generate_ioc_export
from .config import apk_storage_path


def _broadcast(job_id: str, status: str, stage: str):
    """Single place that pushes a stage-transition WebSocket event.
    De-dupes the six copy-pasted `asyncio.run(manager.broadcast(...))`
    blocks that were previously inlined at every transition.

    FIX: this is called from two very different contexts:
      - Celery tasks (plain sync functions, no event loop running at all)
        -> asyncio.run() is correct and required here.
      - main.py's /internal/v1/callback, an `async def` FastAPI endpoint,
        now calls process_ai_callback() (this module) synchronously, which
        means _broadcast() runs on a thread that already HAS a running
        event loop. asyncio.run() raises "cannot be called from a running
        event loop" in that case - this crashed every AI-engine callback
        on the primary (non-reaper) path once main.py was simplified to
        reuse this function.
    Detect which situation we're in and do the right thing for each.
    """
    coro = manager.broadcast(job_id, {
        "status": status,
        "stage": stage,
        "timestamp": datetime.utcnow().isoformat(),
    })
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is not None and loop.is_running():
        # We're on the FastAPI event-loop thread already - schedule it
        # rather than trying to start a second loop.
        loop.create_task(coro)
    else:
        asyncio.run(coro)


def _mark_stage(db, job: AnalysisJob, status: str):
    """Advance a job's status AND its stage_entered_at clock together.
    FIX: the reaper/SLA tasks used to key off `submitted_at`, which never
    changes after upload, so a job's "how long has it been stuck" clock
    effectively started ticking at upload time regardless of which stage
    it was actually in. Every status write should reset this clock."""
    job.status = status
    job.stage_entered_at = datetime.utcnow()
    db.commit()


def _fail_job(db, job: Optional[AnalysisJob], job_id: str, error: Exception):
    """Common failure path for every task below.
    FIX: the original `except Exception: job.status = ...` blocks assumed
    `job` was always bound and non-None. If the job row lookup itself
    failed, or the exception was raised before `job` was assigned, this
    raised a masking AttributeError ('NoneType' has no attribute 'status')
    instead of surfacing the real error - and never touched the DB, so a
    genuinely stuck job stayed stuck with no FAILED marker at all."""
    print(f"[task error] job={job_id}: {error}")
    if job is not None:
        job.status = JobStatus.FAILED
        job.incident_state = IncidentState.OPEN
        job.stage_entered_at = datetime.utcnow()
        db.commit()
        try:
            _broadcast(job_id, JobStatus.FAILED, "FAILED")
        except Exception as broadcast_err:
            print(f"[task error] websocket broadcast also failed: {broadcast_err}")


@celery_app.task(bind=True)
def submit_to_ai_engine(
    self,
    job_id: str,
    apk_path: str,
    ai_engine_url: str,
    callback_url: str,
    source: str
):
    """
    Submit APK to AI Engine for analysis.
    Transitions job from QUEUED to STAGE_1_INGESTION through STAGE_3_AI_ANALYSIS.
    """
    db = SessionLocal()
    job = None
    try:
        job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
        if not job:
            raise Exception(f"Job {job_id} not found")

        _mark_stage(db, job, JobStatus.STAGE_1_INGESTION)
        _broadcast(job_id, job.status, "STAGE_1_INGESTION")

        request = AnalyzeRequest(
            job_id=job_id,
            apk_storage_path=apk_path,
            callback_url=callback_url,
            submitted_source=source
        )

        response = requests.post(
            f"{ai_engine_url}/internal/v1/analyze",
            json=request.model_dump(),
            timeout=30
        )

        if response.status_code == 202:
            accepted = AnalyzeAccepted(**response.json())
            _mark_stage(db, job, JobStatus.STAGE_3_AI_ANALYSIS)
            _broadcast(job_id, job.status, "STAGE_3_AI_ANALYSIS")
        else:
            raise Exception(f"AI Engine returned {response.status_code}: {response.text}")

    except Exception as e:
        _fail_job(db, job, job_id, e)
        raise e
    finally:
        db.close()


@celery_app.task(bind=True)
def process_sandbox_result(self, job_id: str):
    """
    Process job through Android sandbox.
    Transitions from STAGE_4_SANDBOX to STAGE_5_SCORING.
    """
    db = SessionLocal()
    job = None
    try:
        job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
        if not job:
            raise Exception(f"Job {job_id} not found")

        sandbox_url = os.getenv("SANDBOX_SERVICE_URL", "http://android-sandbox:8002")
        apk_path = str(apk_storage_path() / f"{job_id}.apk")

        ai_findings = job.ai_result.get("findings", []) if job.ai_result else []

        sandbox_request = {
            "job_id": job_id,
            "apk_path": apk_path,
            "ai_findings": ai_findings
        }

        response = requests.post(
            f"{sandbox_url}/internal/v1/detonate",
            json=sandbox_request,
            timeout=180  # 3 minutes for sandbox execution
        )

        if response.status_code == 200:
            from .contracts import SandboxResult
            sandbox_result = SandboxResult(**response.json())
            job.sandbox_result = sandbox_result.model_dump()

            for finding in sandbox_result.findings:
                db_finding = Finding(
                    job_id=job_id,
                    finding_id=finding.finding_id,
                    source=finding.source,
                    severity=finding.severity,
                    title=finding.title,
                    class_name=finding.class_name,
                    method_signature=finding.method_signature,
                    description=finding.description,
                    evidence_weight=finding.evidence_weight,
                    citation_validated=finding.citation_validated,
                    corroborated_at_runtime=finding.corroborated_at_runtime
                )
                db.add(db_finding)

            _mark_stage(db, job, JobStatus.STAGE_5_SCORING)
            _broadcast(job_id, job.status, "STAGE_5_SCORING")

            calculate_risk_score_task.delay(job_id)
        else:
            raise Exception(f"Sandbox returned {response.status_code}: {response.text}")

    except Exception as e:
        _fail_job(db, job, job_id, e)
        raise e
    finally:
        db.close()


@celery_app.task(bind=True)
def calculate_risk_score_task(self, job_id: str):
    """
    Calculate consolidated risk score from AI and sandbox results.
    Transitions from STAGE_5_SCORING to STAGE_6_REPORTING.
    """
    db = SessionLocal()
    job = None
    try:
        job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
        if not job:
            raise Exception(f"Job {job_id} not found")

        risk_score = calculate_risk_score(
            ai_result=job.ai_result,
            sandbox_result=job.sandbox_result
        )

        job.risk_score = risk_score.model_dump()

        if risk_score.requires_manual_review:
            job.incident_state = IncidentState.UNDER_REVIEW

        _mark_stage(db, job, JobStatus.STAGE_6_REPORTING)
        _broadcast(job_id, job.status, "STAGE_6_REPORTING")

        generate_reports_task.delay(job_id)

    except Exception as e:
        _fail_job(db, job, job_id, e)
        raise e
    finally:
        db.close()


@celery_app.task(bind=True)
def generate_reports_task(self, job_id: str):
    """
    Generate PDF report and JSON IOC export.
    Transitions from STAGE_6_REPORTING to COMPLETED.
    Also handles severity-based alert routing.
    """
    db = SessionLocal()
    job = None
    try:
        job = db.query(AnalysisJob).filter(AnalysisJob.job_id == job_id).first()
        if not job:
            raise Exception(f"Job {job_id} not found")

        report_path = generate_pdf_report(job_id, job)
        ioc_path = generate_ioc_export(job_id, job)

        job.report_pdf_url = f"/reports/{job_id}.pdf"
        job.ioc_export_json_url = f"/reports/{job_id}_ioc.json"

        if job.risk_score and job.risk_score.get("severity") == "CRITICAL":
            send_critical_alert(job_id, job)
            job.alert_webhook_sent = True
            # FIX: SLA escalation must count down from "alert sent", not
            # from job submission - otherwise a job that spent time queued
            # or in earlier stages eats into its own escalation window
            # before the alert has even gone out.
            job.alert_sent_at = datetime.utcnow()

        _mark_stage(db, job, JobStatus.COMPLETED)
        _broadcast(job_id, job.status, "COMPLETED")

        apk_path = apk_storage_path() / f"{job_id}.apk"
        if apk_path.exists():
            apk_path.unlink()

    except Exception as e:
        _fail_job(db, job, job_id, e)
        raise e
    finally:
        db.close()


def send_critical_alert(job_id: str, job: AnalysisJob):
    """
    Send critical alert (webhook + email simulation).
    In production, this would call real alert endpoints.
    """
    print(f"[CRITICAL ALERT] Job {job_id} - Severity: CRITICAL")
    print(f"[CRITICAL ALERT] Malware Family: {job.ai_result.get('malware_family_assessment') if job.ai_result else 'Unknown'}")
    print(f"[CRITICAL ALERT] Total Score: {job.risk_score.get('total_score') if job.risk_score else 'Unknown'}")

    webhook_url = os.getenv("CRITICAL_ALERT_WEBHOOK_URL")
    if webhook_url:
        try:
            requests.post(
                webhook_url,
                json={
                    "job_id": job_id,
                    "severity": "CRITICAL",
                    "score": job.risk_score.get("total_score") if job.risk_score else None,
                },
                timeout=10,
            )
        except Exception as e:
            # Alerting must never fail the pipeline - log and move on.
            print(f"[CRITICAL ALERT] webhook delivery failed for job {job_id}: {e}")


@celery_app.task
def reaper_stuck_jobs():
    """
    Celery Beat task to reap jobs stuck in STAGE_3_AI_ANALYSIS.
    Polls AI Engine for status and handles timeouts.
    """
    db = SessionLocal()
    try:
        # FIX: was `AnalysisJob.submitted_at < timeout_threshold`, which
        # measured "time since upload" rather than "time stuck in this
        # stage". Use stage_entered_at, which _mark_stage() now updates on
        # every transition, so a job only gets reaped after it has
        # genuinely spent too long in STAGE_3_AI_ANALYSIS specifically.
        timeout_threshold = datetime.utcnow() - timedelta(minutes=5)
        stuck_jobs = db.query(AnalysisJob).filter(
            AnalysisJob.status == JobStatus.STAGE_3_AI_ANALYSIS,
            AnalysisJob.stage_entered_at < timeout_threshold
        ).all()

        ai_engine_url = os.getenv("AI_ENGINE_URL", "http://ai-engine:8001")

        for job in stuck_jobs:
            try:
                response = requests.get(
                    f"{ai_engine_url}/internal/v1/analyze/{job.job_id}",
                    timeout=10
                )

                if response.status_code == 200:
                    result = AIEngineResult(**response.json())
                    process_ai_callback(result)
                else:
                    _fail_job(db, job, job.job_id, Exception(
                        f"AI Engine poll returned {response.status_code}"
                    ))

            except Exception as e:
                print(f"Reaper error for job {job.job_id}: {e}")
                _fail_job(db, job, job.job_id, e)

    finally:
        db.close()


@celery_app.task
def sla_escalation_check():
    """
    Celery Beat task to check for SLA escalations.
    Escalates unacknowledged CRITICAL alerts after configured hours.
    """
    db = SessionLocal()
    try:
        sla_hours = int(os.getenv("SLA_ESCALATION_HOURS", "4"))
        escalation_threshold = datetime.utcnow() - timedelta(hours=sla_hours)

        # FIX: was filtering on `submitted_at`, which starts the clock at
        # upload time - a job could sit in the pipeline for hours before
        # the CRITICAL alert is even sent, and this would burn down (or
        # already exceed) its SLA window before anyone was notified.
        # alert_sent_at is now stamped in generate_reports_task the moment
        # the webhook actually fires.
        critical_jobs = db.query(AnalysisJob).filter(
            AnalysisJob.status == JobStatus.COMPLETED,
            AnalysisJob.incident_state == IncidentState.OPEN,
            AnalysisJob.alert_webhook_sent == True,
            AnalysisJob.alert_escalated == False,
            AnalysisJob.alert_sent_at.isnot(None),
            AnalysisJob.alert_sent_at < escalation_threshold
        ).all()

        for job in critical_jobs:
            if job.risk_score and job.risk_score.get("severity") == "CRITICAL":
                print(f"[SLA ESCALATION] Job {job.job_id} - Escalating after {sla_hours} hours")
                job.alert_escalated = True
                job.incident_state = IncidentState.UNDER_REVIEW
                db.commit()

    finally:
        db.close()


def process_ai_callback(result: AIEngineResult):
    """
    Helper function to process AI Engine callback (shared between HTTP callback and reaper).
    """
    db = SessionLocal()
    try:
        job = db.query(AnalysisJob).filter(AnalysisJob.job_id == result.job_id).first()
        if not job:
            return

        job.ai_result = result.model_dump()
        job.apk_sha256 = result.apk_sha256

        for finding in result.findings:
            db_finding = Finding(
                job_id=job.job_id,
                finding_id=finding.finding_id,
                source=finding.source,
                severity=finding.severity,
                title=finding.title,
                class_name=finding.class_name,
                method_signature=finding.method_signature,
                description=finding.description,
                evidence_weight=finding.evidence_weight,
                citation_validated=finding.citation_validated,
                corroborated_at_runtime=finding.corroborated_at_runtime
            )
            db.add(db_finding)

        _mark_stage(db, job, JobStatus.STAGE_4_SANDBOX)
        _broadcast(job.job_id, job.status, "STAGE_4_SANDBOX")

        process_sandbox_result.delay(job.job_id)

    finally:
        db.close()
