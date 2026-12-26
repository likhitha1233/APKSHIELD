"""
Android Sandbox Service - FastAPI wrapper for Frida-based dynamic analysis.
Exposes internal endpoint for orchestrator to trigger APK detonation.

REWRITE NOTE (see full review): the delivered implementation of this
service simulated results with `time.sleep(2)` and
`random.random() > 0.2` per AI-predicted finding, and never invoked the
Frida hook scripts in frida_hooks/ at all (`run_real_frida_analysis` was a
bare `pass`). That satisfied the SandboxResult schema but corroborated
nothing real - it would report "confirmed at runtime" on findings an APK
never actually did.

This version does one of two things, honestly:
  1. A real device/emulator is reachable over ADB -> install the APK,
     spawn it under Frida with the three hook scripts loaded, observe for
     the dwell window, capture logcat (+ pcap if the device supports it),
     and build findings ONLY from what was actually observed.
  2. No device is reachable -> report SandboxStatus.SKIPPED with a clear
     discrepancy_note explaining why, and zero fabricated findings. Per
     stage5_scoring.py, SKIPPED already correctly triggers
     requires_manual_review - that fallback existed in the contract for
     exactly this situation.

Bringing up a real device (a ReDroid container or an AVD with KVM) is
infrastructure this sandboxed review environment cannot provide or test
end-to-end - see android-sandbox/README.md for what's needed to wire one
up, and tests/test_corroboration.py for what IS verified here: the pure
message -> Finding -> score logic, independent of whether a device exists.
"""

import os
import shutil
import time
import uuid
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import device_manager
from .frida_runner import run_frida_session
from .corroboration import build_sandbox_findings

app = FastAPI(title="Android Sandbox", version="2.0.0")

DWELL_TIME_SECONDS = int(os.getenv("DWELL_TIME_SECONDS", "90"))
WORK_DIR = Path(os.getenv("SANDBOX_WORK_DIR", "/tmp/sandbox"))
# Directories are created lazily on first detonation, never at import time.


class DetonateRequest(BaseModel):
    job_id: str
    apk_path: str
    ai_findings: List[dict] = Field(default_factory=list)


@app.get("/health")
async def health():
    device = device_manager.get_connected_device()
    return {
        "status": "healthy",
        "service": "android-sandbox",
        "device_connected": device is not None,
    }


@app.post("/internal/v1/detonate")
async def detonate(request: DetonateRequest):
    if not os.path.exists(request.apk_path):
        raise HTTPException(status_code=404, detail=f"APK not found at {request.apk_path}")

    device_serial = device_manager.get_connected_device()

    if device_serial is None:
        # Honest fallback - see module docstring. No random numbers, no
        # fabricated findings, no fake "corroborated_at_runtime": True.
        return {
            "job_id": request.job_id,
            "sandbox_status": "SKIPPED",
            "behaviours_predicted": len(request.ai_findings),
            "behaviours_confirmed": 0,
            "findings": [],
            "network_iocs": [],
            "anti_evasion_detected": False,
            "dwell_time_seconds": 0.0,
            "sandbox_score_raw": 0.0,
            "discrepancy_notes": [
                "No Android device or emulator was reachable over ADB - "
                "dynamic analysis was skipped. This job requires manual "
                "review because runtime corroboration could not be "
                "performed. See android-sandbox/README.md to wire up a "
                "ReDroid container or AVD."
            ],
        }

    return _run_real_detonation(request, device_serial)


def _run_real_detonation(request: DetonateRequest, device_serial: str) -> dict:
    start_time = time.time()
    discrepancy_notes: list[str] = []
    package_name: Optional[str] = None
    installed = False
    pcap_proc = None
    job_work_dir = WORK_DIR / request.job_id
    job_work_dir.mkdir(parents=True, exist_ok=True)

    try:
        package_name = device_manager.get_package_name(request.apk_path)
        if not package_name:
            discrepancy_notes.append("Could not extract package name from APK manifest.")
            return _failed_result(request, start_time, discrepancy_notes)

        device_manager.clear_logcat(device_serial)

        installed = device_manager.install_apk(device_serial, request.apk_path)
        if not installed:
            discrepancy_notes.append(f"adb install failed for package {package_name}.")
            return _failed_result(request, start_time, discrepancy_notes)

        pcap_proc = device_manager.start_pcap_capture(
            device_serial, str(job_work_dir / "capture.pcap")
        )
        if pcap_proc is None:
            discrepancy_notes.append(
                "Network capture unavailable on this device (no tcpdump) - "
                "network_iocs may be incomplete."
            )

        frida_result = run_frida_session(
            device_serial=device_serial,
            package_name=package_name,
            dwell_time_seconds=DWELL_TIME_SECONDS,
        )
        discrepancy_notes.extend(frida_result.errors)

        logcat_text = device_manager.capture_logcat(
            device_serial, package_name, duration_seconds=2
        )
        if logcat_text:
            job_work_dir.joinpath("logcat.txt").write_text(logcat_text)

        corroboration = build_sandbox_findings(
            frida_messages=frida_result.messages,
            ai_findings=request.ai_findings,
        )

        dwell_time = time.time() - start_time

        if not frida_result.attach_succeeded:
            status = "FAILED"
            discrepancy_notes.append("Frida could not attach to the target process.")
        elif discrepancy_notes:
            status = "PARTIAL"
        else:
            status = "SUCCESS"

        return {
            "job_id": request.job_id,
            "sandbox_status": status,
            "behaviours_predicted": corroboration["behaviours_predicted"],
            "behaviours_confirmed": corroboration["behaviours_confirmed"],
            "findings": corroboration["findings"],
            "network_iocs": corroboration["network_iocs"],
            "anti_evasion_detected": corroboration["anti_evasion_detected"],
            "dwell_time_seconds": dwell_time,
            "sandbox_score_raw": corroboration["sandbox_score_raw"],
            "discrepancy_notes": discrepancy_notes,
        }

    finally:
        if package_name:
            device_manager.force_stop_app(device_serial, package_name)
            if installed:
                device_manager.uninstall_apk(device_serial, package_name)
        if pcap_proc is not None:
            device_manager.stop_pcap_capture(
                device_serial, pcap_proc, str(job_work_dir / "capture.pcap")
            )
        shutil.rmtree(job_work_dir, ignore_errors=True)


def _failed_result(request: DetonateRequest, start_time: float, discrepancy_notes: list[str]) -> dict:
    return {
        "job_id": request.job_id,
        "sandbox_status": "FAILED",
        "behaviours_predicted": len(request.ai_findings),
        "behaviours_confirmed": 0,
        "findings": [],
        "network_iocs": [],
        "anti_evasion_detected": False,
        "dwell_time_seconds": time.time() - start_time,
        "sandbox_score_raw": 0.0,
        "discrepancy_notes": discrepancy_notes,
    }
