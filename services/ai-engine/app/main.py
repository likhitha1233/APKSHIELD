"""
APKShield AI Engine (Part A) -- FastAPI service exposing exactly the three
endpoints defined in the frozen integration contract (Document 1, Section 5.4).
"""
from __future__ import annotations
import asyncio
import logging
import os
import tempfile
import time
import traceback
from pathlib import Path
from typing import Dict

import httpx
from fastapi import FastAPI, HTTPException

from app.contracts import AnalyzeRequest, AnalyzeAccepted, AIEngineResult, AIStageStatus, DecompilationStatus
from app.stage1_ingestion import run_stage1
from app.stage2_decompile import run_stage2
from app.stage3_ai_analysis import run_stage3
from app.threat_intel.hash_db import HashDB
from app.threat_intel.ipc2_db import IPC2DB

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ai-engine")

app = FastAPI(title="APKShield AI Engine", version="1.0.0")

_THREAT_INTEL_DIR = Path(tempfile.gettempdir()) / "apkshield" / "threat-intel"
HASH_DB_PATH = os.environ.get("LOCAL_HASH_DB_PATH", str(_THREAT_INTEL_DIR / "hashes.db"))
IPC2_DB_PATH = os.environ.get("LOCAL_IPC2_DB_PATH", str(_THREAT_INTEL_DIR / "ipc2.db"))
JADX_WORK_DIR = os.environ.get("JADX_WORK_DIR", "/tmp/apkshield-jadx")

# The threat-intel databases are opened lazily on first use (they default to
# a per-user temp directory), so importing the app creates no directories.
_hash_db = None
_ipc2_db = None


def _get_hash_db() -> HashDB:
    global _hash_db
    if _hash_db is None:
        _hash_db = HashDB(HASH_DB_PATH)
    return _hash_db


def _get_ipc2_db() -> IPC2DB:
    global _ipc2_db
    if _ipc2_db is None:
        _ipc2_db = IPC2DB(IPC2_DB_PATH)
    return _ipc2_db

# In-memory result cache keyed by job_id, serving GET /internal/v1/analyze/{job_id}.
# This is NOT the system of record (the orchestrator's Postgres is) -- it's
# just this service's own local view, adequate for the callback-fallback poll.
_results_cache: Dict[str, AIEngineResult] = {}
_in_progress: set[str] = set()


@app.get("/internal/v1/health")
async def health():
    return {"status": "ok"}


@app.post("/internal/v1/analyze", response_model=AnalyzeAccepted, status_code=202)
async def analyze(request: AnalyzeRequest):
    if request.job_id in _in_progress or request.job_id in _results_cache:
        return AnalyzeAccepted(job_id=request.job_id, accepted=True)

    _in_progress.add(request.job_id)
    asyncio.create_task(_run_pipeline_and_callback(request))
    return AnalyzeAccepted(job_id=request.job_id, accepted=True)


@app.get("/internal/v1/analyze/{job_id}")
async def get_analysis(job_id: str):
    if job_id in _results_cache:
        return _results_cache[job_id]
    if job_id in _in_progress:
        return {"status": "PROCESSING"}
    raise HTTPException(status_code=404, detail="Unknown job_id")


async def _run_pipeline_and_callback(request: AnalyzeRequest) -> None:
    """Runs Stages 1-3 in a background thread (the underlying work is
    synchronous/CPU+IO-bound: Androguard, JADX subprocess, Claude API call),
    then POSTs the result to the callback_url. On ANY failure, still fires a
    callback with status=FAILED -- an exception must never mean the
    orchestrator waits forever with nothing to see.

    Stage 1/2 (hashing, decompilation) and Stage 3 (the AI call) are run in
    separate steps so that a Stage-3-only failure -- e.g. a missing
    ANTHROPIC_API_KEY, confirmed by live testing in this sandbox -- reports
    accurately against what Stage 2 actually found, instead of a generic
    all-FAILED fallback that would wrongly claim decompilation itself broke.
    """
    stage1_result = None
    stage2_result = None
    try:
        stage1_result, stage2_result = await asyncio.to_thread(_run_stages_1_and_2, request)
        result = await asyncio.to_thread(_run_stage3_and_assemble, request, stage1_result, stage2_result)
    except Exception as exc:  # noqa: BLE001 -- deliberately broad: must always callback
        logger.error("Pipeline failed for job %s: %s", request.job_id, traceback.format_exc())
        result = AIEngineResult(
            job_id=request.job_id,
            apk_sha256=stage1_result.apk_sha256 if stage1_result else "",
            status=AIStageStatus.FAILED,
            hash_known=stage1_result.hash_known if stage1_result else False,
            # Report Stage 2's REAL outcome if we got that far; only fall
            # back to FAILED if decompilation itself never completed.
            decompilation_status=(
                DecompilationStatus(stage2_result.decompilation_status) if stage2_result
                else DecompilationStatus.FAILED
            ),
            classes_analyzed=0,
            classes_total_prioritized=len(stage2_result.prioritized_classes) if stage2_result else 0,
            tokens_used_estimate=0,
            attack_chain_summary="",
            findings=[],
            ai_score_raw=0.0,
            analysis_duration_seconds=0.0,
            natural_language_summary="AI analysis (Stage 3) failed; static evidence from Stage 1-2 may still be usable for manual review.",
            error_message=str(exc),
        )

    _results_cache[request.job_id] = result
    _in_progress.discard(request.job_id)

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            await client.post(request.callback_url, json=result.model_dump(mode="json"))
    except httpx.HTTPError as exc:
        # The orchestrator's own reaper/poll fallback (Document 2, Section
        # 3.1) covers this case -- GET /internal/v1/analyze/{job_id} still
        # has the result cached above even if the callback POST itself fails.
        logger.warning("Callback POST failed for job %s: %s", request.job_id, exc)


def _run_stages_1_and_2(request: AnalyzeRequest):
    stage1 = run_stage1(request.apk_storage_path, _get_hash_db())
    jadx_out_dir = str(Path(JADX_WORK_DIR) / request.job_id)
    stage2 = run_stage2(request.apk_storage_path, jadx_out_dir)
    return stage1, stage2


def _run_stage3_and_assemble(request: AnalyzeRequest, stage1, stage2) -> AIEngineResult:
    t0 = time.time()
    stage3 = run_stage3(stage2)

    status = AIStageStatus.SUCCESS
    if stage2.decompilation_status == "FAILED" and not stage2.prioritized_classes:
        status = AIStageStatus.ESCALATED

    return AIEngineResult(
        job_id=request.job_id,
        apk_sha256=stage1.apk_sha256,
        status=status,
        hash_known=stage1.hash_known,
        decompilation_status=DecompilationStatus(stage3["decompilation_status"]),
        classes_analyzed=stage3["classes_analyzed"],
        classes_total_prioritized=stage3["classes_total_prioritized"],
        tokens_used_estimate=stage3["tokens_used_estimate"],
        malware_family_assessment=stage3["malware_family_assessment"],
        attack_chain_summary=stage3["attack_chain_summary"],
        findings=stage3["findings"],
        ai_score_raw=stage3["ai_score_raw"],
        obfuscation_detected=stage3["obfuscation_detected"],
        obfuscation_risk_flag=stage3["obfuscation_risk_flag"],
        prompt_injection_flags=stage3["prompt_injection_flags"],
        hallucinated_citations_filtered=stage3["hallucinated_citations_filtered"],
        analysis_duration_seconds=round(time.time() - t0, 2),
        natural_language_summary=stage3["natural_language_summary"],
        error_message=None,
    )
