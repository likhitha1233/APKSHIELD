"""
Real Frida instrumentation runner.

Replaces the original `run_real_frida_analysis()` stub (which was a bare
`pass`) with an actual spawn -> attach -> load hooks -> resume -> collect
implementation. This is the piece that makes the three files in
frida_hooks/ do something instead of sitting there unused.

Requires: a reachable frida-server on the target device/emulator (the
Dockerfile/README for a real deployment need to arrange for that - see
android-sandbox/README.md) and the `frida` Python bindings (already in
requirements.txt).
"""

import time
from pathlib import Path
from typing import Callable, Optional

try:
    import frida
except ImportError:  # pragma: no cover - frida is in requirements.txt
    frida = None

HOOKS_DIR = Path(__file__).resolve().parent.parent / "frida_hooks"
HOOK_FILES = ["sms_hook.js", "accessibility_hook.js", "network_hook.js"]


class FridaRunResult:
    def __init__(self):
        self.messages: list[dict] = []
        self.errors: list[str] = []
        self.attach_succeeded = False


def _load_hook_sources() -> dict[str, str]:
    sources = {}
    for filename in HOOK_FILES:
        path = HOOKS_DIR / filename
        if path.exists():
            sources[filename] = path.read_text()
    return sources


def run_frida_session(
    device_serial: str,
    package_name: str,
    dwell_time_seconds: int,
    on_message: Optional[Callable[[dict], None]] = None,
) -> FridaRunResult:
    """
    Spawn `package_name` under Frida on `device_serial`, load every hook in
    frida_hooks/, resume the process, and collect `send()` messages for
    `dwell_time_seconds`. Returns whatever was captured even on partial
    failure (e.g. one hook script errors but others load fine) - only
    raises if Frida itself can't attach at all, which the caller (main.py)
    treats as SandboxStatus.FAILED / PARTIAL rather than crashing the
    whole job.
    """
    result = FridaRunResult()

    if frida is None:
        result.errors.append("frida Python bindings not installed")
        return result

    hook_sources = _load_hook_sources()
    if not hook_sources:
        result.errors.append(f"no hook scripts found in {HOOKS_DIR}")

    def _on_message(message, data):
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, dict):
                result.messages.append(payload)
                if on_message:
                    on_message(payload)
        elif message.get("type") == "error":
            result.errors.append(str(message.get("description", message)))

    scripts = []
    try:
        device = frida.get_device(device_serial, timeout=10)
        pid = device.spawn([package_name])
        session = device.attach(pid)
        result.attach_succeeded = True

        for filename, source in hook_sources.items():
            try:
                script = session.create_script(source)
                script.on("message", _on_message)
                script.load()
                scripts.append(script)
            except Exception as e:
                result.errors.append(f"{filename}: failed to load ({e})")

        device.resume(pid)

        # Passive collection window - the hooks push messages asynchronously
        # via send(); we just need to keep the process alive to receive them.
        time.sleep(dwell_time_seconds)

    except Exception as e:
        result.errors.append(f"frida attach/spawn failed: {e}")
    finally:
        for script in scripts:
            try:
                script.unload()
            except Exception:
                pass

    return result
