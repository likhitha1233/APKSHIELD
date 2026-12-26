"""
ADB-facing helpers for the Android sandbox.

Everything here is a thin wrapper around `adb`/`aapt` subprocess calls. It's
deliberately separated from frida_runner.py and main.py so that:
  - the "is a real device even reachable" check is one obvious function
    (`get_connected_device`), and
  - main.py can cleanly fall back to SandboxStatus.SKIPPED when it isn't,
    instead of silently fabricating a result the way the original
    `random.random() > 0.2` implementation did.

This module requires the Android platform-tools (`adb`) to be on PATH. The
Dockerfile installs them. If no device/emulator is attached (no ReDroid
container, no AVD, no physical device over USB passthrough), every function
here returns None/False/empty rather than raising - callers are expected to
check for that and report SandboxStatus.SKIPPED, not crash.
"""

import subprocess
import time
from pathlib import Path
from typing import Optional


ADB_TIMEOUT = 15


def _run(cmd: list[str], timeout: int = ADB_TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def get_connected_device() -> Optional[str]:
    """Return the serial of the first connected/emulator ADB device, or
    None if nothing is attached. This is the single source of truth for
    "can we actually run a real dynamic analysis right now"."""
    try:
        result = _run(["adb", "devices"])
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None

    if result.returncode != 0:
        return None

    for line in result.stdout.strip().splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            return parts[0]

    return None


def get_package_name(apk_path: str) -> Optional[str]:
    """Extract the package name from the APK manifest.
    Prefers `aapt dump badging` (fast, ships with Android build-tools).
    Falls back to androguard (pure Python, no native Android SDK needed)
    if aapt isn't on PATH, so this still works in a slimmer image."""
    try:
        result = _run(["aapt", "dump", "badging", apk_path], timeout=30)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if line.startswith("package:"):
                    for token in line.split():
                        if token.startswith("name="):
                            return token.split("=", 1)[1].strip("'\"")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    try:
        from androguard.core.apk import APK
        return APK(apk_path).get_package()
    except Exception:
        return None


def install_apk(serial: str, apk_path: str) -> bool:
    try:
        result = _run(["adb", "-s", serial, "install", "-r", "-g", apk_path], timeout=60)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def uninstall_apk(serial: str, package_name: str) -> bool:
    try:
        result = _run(["adb", "-s", serial, "uninstall", package_name], timeout=30)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def clear_logcat(serial: str):
    try:
        _run(["adb", "-s", serial, "logcat", "-c"])
    except subprocess.TimeoutExpired:
        pass


def capture_logcat(serial: str, package_name: str, duration_seconds: int) -> str:
    """Blocking capture of logcat for `duration_seconds`, filtered to lines
    that mention the target package. Returns raw text (may be empty)."""
    try:
        proc = subprocess.Popen(
            ["adb", "-s", serial, "logcat", "-v", "time"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
    except FileNotFoundError:
        return ""

    lines = []
    deadline = time.time() + duration_seconds
    try:
        while time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            line = proc.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            if package_name and package_name not in line:
                continue
            lines.append(line.rstrip())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    return "\n".join(lines)


def start_pcap_capture(serial: str, out_path: str) -> Optional[subprocess.Popen]:
    """Best-effort on-device pcap capture via tcpdump. Most stock
    device/emulator images don't ship tcpdump and/or don't grant it
    permission without root, so this is allowed to simply fail - callers
    should treat a None return as "no network capture available" rather
    than an error."""
    try:
        check = _run(["adb", "-s", serial, "shell", "which", "tcpdump"])
        if check.returncode != 0 or not check.stdout.strip():
            return None
        device_pcap = "/sdcard/apkshield_capture.pcap"
        proc = subprocess.Popen(
            ["adb", "-s", serial, "shell", "tcpdump", "-i", "any", "-w", device_pcap],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return proc
    except FileNotFoundError:
        return None


def stop_pcap_capture(serial: str, proc: Optional[subprocess.Popen], local_out_path: str) -> bool:
    if proc is None:
        return False
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        pass
    try:
        pull = _run(["adb", "-s", serial, "pull", "/sdcard/apkshield_capture.pcap", local_out_path], timeout=30)
        return pull.returncode == 0 and Path(local_out_path).exists()
    except subprocess.TimeoutExpired:
        return False


def launch_app(serial: str, package_name: str) -> bool:
    try:
        result = _run([
            "adb", "-s", serial, "shell", "monkey",
            "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1",
        ], timeout=20)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def force_stop_app(serial: str, package_name: str):
    try:
        _run(["adb", "-s", serial, "shell", "am", "force-stop", package_name], timeout=10)
    except subprocess.TimeoutExpired:
        pass
