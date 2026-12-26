# APKShield AI Engine (Part A) — Likhitha

Stages 1–3 of the APKShield pipeline: ingestion, decompilation (Androguard +
JADX), and GenAI reverse engineering. Standalone FastAPI microservice — see
Document 1 for the full spec and the integration contract.

## Get a working key in 2 minutes — no payment, no card

The LLM provider is pluggable (`LLM_PROVIDER` env var). It defaults to
**Gemini via Google AI Studio** — genuinely free, no credit card, no
expiration, and its free-tier token-per-minute allowance comfortably covers
a single APK analysis (~30-65k tokens), unlike some other free tiers that
would bottleneck on that.

1. Go to **https://aistudio.google.com/apikey**, sign in with any Google account.
2. Click **"Create API key"** — no billing setup, no card prompt for the free tier.
3. Put it in `.env`: `GOOGLE_API_KEY=<your key>` (leave `LLM_PROVIDER=gemini`, already the default).
4. Run it — see "Running standalone" below.

If real Anthropic credits show up later, set `LLM_PROVIDER=anthropic` and fill in
`ANTHROPIC_API_KEY` — zero code changes needed, same schema, same citation
validation, same scoring. Both provider paths are covered by their own
mocked-response test suites (`tests/test_stage3_dry_run.py` for Anthropic,
`tests/test_stage3_gemini_dry_run.py` for Gemini).

## Status (from the earlier build pass)

These notes come from the earlier build pass. The check re-run in this repository is the test suite (`20 passed`; see the root README). Live LLM calls were not verified here.

- **Real dependency install**: fastapi, pydantic, anthropic, google-genai, androguard all installed and import cleanly.
- **Real JADX (v1.5.6)** downloaded from its official GitHub release and confirmed runnable (`jadx --version`).
- **Real Androguard analysis** run against a genuine open-source APK (Fossify Calculator, `org.fossify.math`, 5,991 classes) — manifest parsing, permission extraction, and the class cross-reference graph all confirmed working on real bytecode.
- **Real end-to-end decompilation pipeline**: Androguard static analysis + JADX subprocess decompilation + class prioritization + string segregation, run against the real APK, producing 13 correctly-identified app classes (zero framework-stub false positives) with 10/13 real JADX source coverage.
- **Real FastAPI service**, started with `uvicorn`, exercised via live HTTP: `/internal/v1/health`, `POST /internal/v1/analyze`, `GET /internal/v1/analyze/{job_id}`, and the async callback POST to a mock receiver — all confirmed working, including the graceful-failure path, re-confirmed after the Gemini provider swap.
- **Gemini integration verified against the actual installed `google-genai` SDK** (not assumed from memory): confirmed `response_json_schema` accepts a standard JSON Schema dict directly (the same schema Anthropic's tool-use path already used, reused verbatim), confirmed the client reads `GOOGLE_API_KEY` from env automatically, confirmed the response object's real field names (`response.text`, `response.usage_metadata.total_token_count`).
- **20/20 pytest tests pass**: citation-hallucination filtering, prompt-injection embedded-string flagging, Stage 3 scoring math (via mocked responses for *both* providers), schema conformance, and a regression fixture captured from a real live run.

## Three real bugs found and fixed by testing against real bytecode (not assumed from the spec)

1. **Method signatures**: Androguard exposes smali type descriptors (`(F)F`), not JADX's human-readable parameter names (`onReceive(Context ctx, Intent intent)`). Citation validation now matches on method *name* (stable across both representations), extracted via regex from whatever signature the model cites.
2. **DEX string extraction**: `AnalyzeAPK`'s second return value is a *list* of DEX objects (an APK can carry `classes.dex`, `classes2.dex`, ...), not a single object — fixed the iteration accordingly. Confirmed 22,122 real strings extracted from the test APK, 28 of them over the 256-char prompt-injection threshold.
3. **Framework-class pollution**: Androguard's class graph includes referenced-but-undefined SDK stubs (`android.view.WindowManager`, etc.) needed for its cross-reference graph. These were being incorrectly flagged as "prioritized for AI analysis" since a naive string search trivially matched a class against its own name. Fixed by filtering on `cls.is_external()` and matching real cross-references (`method.get_xref_to()`) instead of string search — this alone cut the false "prioritized" count from 19 to 13 real app classes.

A fourth item is a known, honest limitation, not a bug: JADX occasionally renames obfuscated package segments with a `p<digits>` prefix on disk (observed: `d3` → `p022d3`). A normalization fallback recovers most of these; 3 of 13 classes in the test APK still didn't resolve (genuinely obfuscated single-letter packages JADX itself couldn't cleanly decompile) — this is exactly the `PARTIAL` decompilation-status case the source spec's own failure-mode table already anticipates, and Stage 3 degrades gracefully rather than failing outright.

## What needs a manual step from you

1. **A real `GOOGLE_API_KEY`** (see above — 2 minutes, no card) — Stage 3's actual model call has never been exercised end-to-end live in this build sandbox. The surrounding logic is verified via mocked-response tests for both providers, and the live smoke test proved the failure path degrades gracefully — but run one real analysis once you've got a key.
2. **Watch Gemini's free-tier rate limits** if you're batch-running the 30-APK validation corpus back to back — check your live limits at aistudio.google.com once you're in (they're generous but not unlimited); add a short sleep between requests if you hit a 429.
3. **Threat-intel sync** (`app/threat_intel/sync.py`) — this build sandbox's network egress allowlist doesn't include `abuse.ch`, so the MalwareBazaar/Feodo Tracker/SSL Blacklist bulk sync has never actually run. The SQLite storage layer underneath it *is* verified.
4. **Docker build** — no Docker daemon in this sandbox, so `Dockerfile`/`docker-compose.standalone.yml` are written and reviewed but never actually built. Run `docker compose -f docker-compose.standalone.yml up --build` on your own machine to confirm.
5. **Validation-corpus testing** — no real malware samples were downloaded or analyzed anywhere in this build. The only APK tested is the legitimate, open-source Fossify Calculator, used purely as a benign false-positive canary.

## Running standalone

```bash
cp .env.example .env   # fill in GOOGLE_API_KEY at minimum
docker compose -f docker-compose.standalone.yml up --build
curl http://localhost:8001/internal/v1/health
```

## Running tests

```bash
pip install -r requirements.txt --break-system-packages
PYTHONPATH=. pytest tests/ -v
```

## Folder structure

See Document 1, Section 2 — this README doesn't repeat it; the folders on disk match that spec exactly.
