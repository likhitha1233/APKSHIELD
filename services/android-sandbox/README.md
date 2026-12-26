# services/android-sandbox — Stage 4 dynamic analysis

FastAPI wrapper exposing `POST /internal/v1/detonate`, consumed by the
orchestrator (`tasks.process_sandbox_result`).

## What changed in this review

The originally delivered `app/main.py` simulated results with
`time.sleep(2)` and `random.random() > 0.2` per predicted finding, and
never actually invoked `frida_hooks/*.js` (`run_real_frida_analysis` was a
bare `pass`). That has been replaced with:

- `device_manager.py` — ADB device discovery, package-name extraction
  (`aapt`, falling back to androguard), install/uninstall, logcat capture,
  best-effort pcap capture.
- `frida_runner.py` — spawns the target app under Frida, loads all three
  hook scripts, resumes, and collects `send()` messages for the dwell
  window. This is what actually uses `frida_hooks/`.
- `corroboration.py` — pure logic turning raw hook messages into
  contract-shaped `Finding`s, matching them against the AI Engine's
  predicted findings, and computing `sandbox_score_raw` with the exact
  same point values as `stage5_scoring.calculate_sandbox_score()`
  (duplicated intentionally — see the comment in that file — because this
  is a separately deployed service and can't import across the boundary).
- `main.py` — if no device is reachable, returns `SandboxStatus.SKIPPED`
  with an honest `discrepancy_notes` entry instead of fabricating data.
  Per `stage5_scoring.py`, `SKIPPED` already correctly forces manual
  review — that's the contract's own designed-in escape hatch for exactly
  this situation, and no random numbers are needed to reach it.

## What's tested vs. what needs a real device

`tests/` covers the parts that don't need a device:
- `test_corroboration.py` — the message → Finding → score logic (pure
  functions, 6 tests).
- `test_main_fallback.py` — the `/internal/v1/detonate` endpoint's
  `SKIPPED` fallback path when no device is attached, and its 404 on a
  missing APK (3 tests, using FastAPI's `TestClient` with the device check
  monkeypatched).

Run them:

```bash
pip install -r requirements.txt
pytest
```

**Not verified in this review** (no Android runtime is available in that
environment): the actual `device_manager.py` ADB calls and
`frida_runner.py`'s spawn/attach/hook-load sequence against a real
device. Before demo day:

1. Bring up a device. Two realistic options:
   - **ReDroid** (`docker run -itd --privileged redroid/redroid`) — a
     containerized Android runtime, no KVM required, easiest to fit into
     `docker-compose.local.yml`.
   - A real AVD with KVM passthrough if your demo machine supports it.
2. Push and start `frida-server` matching the device's ABI on it
   (`adb push frida-server /data/local/tmp/ && adb shell "chmod 755
   /data/local/tmp/frida-server && /data/local/tmp/frida-server &"`).
3. `adb devices` should show it before you hit `/internal/v1/detonate`.
4. Run one real, known-behavior test APK through the full pipeline and
   confirm at least one hook fires (Section 7's own required test).

## Endpoints

- `GET /health` — reports whether a device is currently connected.
- `POST /internal/v1/detonate` — `{job_id, apk_path, ai_findings}` in,
  `SandboxResult` (matching `orchestrator/app/contracts.py`) out.
