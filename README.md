# APKSHIELD (PROTOTYPE)

APKSHIELD is a prototype pipeline for analysing suspicious Android APK files.
It combines static analysis (Androguard + JADX), an LLM review of prioritised
decompiled classes, and optional dynamic analysis on a real Android device
with Frida. It produces a risk score, a PDF report and a JSON IOC export.

This is a prototype. It is not production software.

[![CI](https://github.com/likhitha1233/APKSHIELD/actions/workflows/ci.yml/badge.svg)](https://github.com/likhitha1233/APKSHIELD/actions/workflows/ci.yml)

## Architecture

```
apps/web (Next.js) --HTTP/WS--> services/orchestrator (FastAPI + Celery)
                                     |         |             |
                                     v         v             v
                        services/ai-engine  Postgres   services/android-sandbox
                        (Androguard, JADX,  + Redis    (ADB + Frida, real device)
                         Gemini/Anthropic)
```

## Pipeline stages (as implemented)

1. **Stage 1 - Ingestion** (`ai-engine/app/stage1_ingestion.py`): computes the APK SHA256 and looks it up in the local hash DB. A hash miss counts as an unknown sample; analysis continues.
2. **Stage 2 - Decompilation** (`stage2_decompile.py`): Androguard extracts the package, permissions, class manifest and API cross-references. JADX decompiles to pseudo-Java. Classes that call priority APIs are prioritised. String constants over 256 characters go to a separate inventory and are never inlined.
3. **Stage 3 - AI analysis** (`stage3_ai_analysis.py`): sends up to 40 prioritised classes to the configured LLM (default: Gemini 2.5 Flash; Anthropic optional). Findings must cite classes and methods from the manifest; invalid citations are dropped. Findings are scored with the risk registry (AI score 0-75).
4. **Stage 4 - Sandbox** (`services/android-sandbox`): on a reachable ADB device, installs the APK, spawns it under Frida with three hook scripts, captures logcat and builds findings only from observed events. With no device it returns `SKIPPED` and the job needs manual review.
5. **Stage 5 - Scoring** (`orchestrator/app/stage5_scoring.py`): combines the AI score (0-75) and the sandbox score (0-25) into 0-100 and a severity: CRITICAL 70+, HIGH 40-69, MEDIUM 20-39, LOW 0-19.
6. **Stage 6 - Reporting** (`orchestrator/app/stage6_reporting.py`): writes a PDF report and a JSON IOC export. A CRITICAL job can call an optional webhook. The stored APK is deleted after this stage.

## Services and tests

Test counts come from `make test` on the last commit:

| Part | Path | Tests |
|------|------|-------|
| AI engine (Stages 1-3) | `services/ai-engine` | 20 |
| Orchestrator (API, scoring, reports, analyst chat) | `services/orchestrator` | 74 |
| Android sandbox (Stage 4, no-device path) | `services/android-sandbox` | 9 |
| Web UI (Next.js) | `apps/web` | not run - see Status |

Total: 103 Python tests pass. CI (`.github/workflows/ci.yml`) runs the three Python jobs.

## Quickstart

### Tests without Docker (3 commands)

```bash
git clone https://github.com/likhitha1233/APKSHIELD.git
cd APKSHIELD
make test   # creates one venv per service, installs requirements.txt, runs pytest
```

The tests use mocks and need no API key, no device and no Docker.

### Full stack with keys

```bash
cp services/ai-engine/.env.example services/ai-engine/.env
cp services/orchestrator/.env.example services/orchestrator/.env
# put your GOOGLE_API_KEY in both .env files (default provider: gemini / gemini-2.5-flash)
cp apps/web/.env.local.example apps/web/.env.local
docker compose -f docker-compose.local.yml --profile full up --build
```

Compose reads `services/ai-engine/.env` and `services/orchestrator/.env`; it
does not use the `*.example` files. You can also start each service without
Docker (see each service README). The web UI is configured for
`http://localhost:3000` and the orchestrator for `http://localhost:8000`.

## Configuration

| Variable | Service | Default / purpose |
|---|---|---|
| `LLM_PROVIDER` | ai-engine, orchestrator | `gemini` (or `anthropic`) |
| `GOOGLE_API_KEY` | ai-engine, orchestrator | for Gemini; without a key Stage 3 fails gracefully |
| `GEMINI_MODEL_ID` | ai-engine, orchestrator | `gemini-2.5-flash` |
| `ANTHROPIC_API_KEY`, `CLAUDE_MODEL_ID` | ai-engine, orchestrator | optional Anthropic provider (`claude-sonnet-5`) |
| `DATABASE_URL` | orchestrator | Postgres URL; the tests use a temporary SQLite file |
| `REDIS_URL` | orchestrator | Celery broker/backend and WebSocket pub/sub |
| `AI_ENGINE_URL`, `AI_ENGINE_CALLBACK_URL`, `SANDBOX_SERVICE_URL` | orchestrator | service addresses |
| `APK_STORAGE_PATH`, `REPORT_STORAGE_PATH` | orchestrator | storage dirs; default is a temp dir; compose uses `/data/apks`, `/data/reports` |
| `SLA_ESCALATION_HOURS` | orchestrator | `4` |
| `CRITICAL_ALERT_WEBHOOK_URL` | orchestrator | optional; POSTed on a CRITICAL job |
| `LOCAL_HASH_DB_PATH`, `LOCAL_IPC2_DB_PATH` | ai-engine | SQLite threat-intel DB paths |
| `MALWAREBAZAAR_AUTH_KEY` | ai-engine sync | free key for MalwareBazaar |
| `JADX_BINARY`, `JADX_WORK_DIR` | ai-engine | JADX path (else `jadx` on PATH), temp work dir |
| `SERVICE_PORT` | ai-engine | `8001` |
| `DWELL_TIME_SECONDS`, `SANDBOX_WORK_DIR` | android-sandbox | `90`, `/tmp/sandbox` |
| `NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_WS_URL` | web | orchestrator URL |

## Data flows

- Decompiled code, the class manifest and findings are sent to the chosen LLM provider (Google Gemini by default; Anthropic if selected) for Stage 3 and for analyst chat. The APK binary itself is not sent to the LLM.
- `ai-engine/app/threat_intel/sync.py` downloads public threat-intel feeds from abuse.ch (MalwareBazaar, Feodo Tracker, SSL Blacklist). The pipeline does not run it.
- If `CRITICAL_ALERT_WEBHOOK_URL` is set, a CRITICAL job sends a webhook POST with job id, severity and score.
- Uploaded APKs are stored on local storage and deleted after report generation.

## Status / not verified

- Docker build and `docker compose` run: not verified (no Docker in the build environment).
- Compose changes in this repo (`.env` files, network notes): not tested with Docker; the YAML is parsed with Python.
- Live LLM calls (Gemini/Anthropic): not verified; tests use mocks. No key is included.
- Real device analysis (ADB + Frida): not verified; only the no-device `SKIPPED` path and pure logic are tested.
- Malware corpus: no malware samples were downloaded or analysed.
- Threat-intel sync against abuse.ch: not verified (not run).
- Web build: web build not verified (`npm ci` fails because there is no `package-lock.json`; no web job in CI).

## Limitations

- The orchestrator and android-sandbox containers run as root.
- No network isolation by default: `docker-compose.local.yml` uses a normal bridge network with outbound access.
- No automatic prompt-injection detection. Untrusted decompiled code is placed in a separate, marked `<code_artifact>` block in the prompt (tested); the automatic detector is not wired in and `prompt_injection_flags` stays empty.
- The message used for the optional alert webhook and the compose database credentials are for local development only.
- CORS allows all origins.

## Development note

Parts of this project were developed with the help of an AI coding assistant. What is verified is what the test suite and CI check.

## Third-party tools

JADX, Frida, Androguard and ADB are external tools under their own licences; they are not bundled in this repository.

- `services/ai-engine/Dockerfile` downloads the JADX 1.5.6 release zip from the `skylot/jadx` GitHub releases and unpacks it to `/opt/jadx`; Androguard is installed from PyPI via `requirements.txt`.
- `services/android-sandbox/Dockerfile` installs `android-tools-adb` from apt and `frida` / `frida-tools` from PyPI; Androguard is installed from `requirements.txt`. The hook scripts in `frida_hooks/` are part of this repository.
- `services/orchestrator/Dockerfile` installs its Python requirements from PyPI.

See `docs/review-notes.md` for the earlier review notes, `SECURITY.md` for responsible use, and each service README for details.
