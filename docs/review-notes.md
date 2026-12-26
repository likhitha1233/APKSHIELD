# APKShield — Merged, Fixed Project (Part A + Part B)

Combined from Likhitha's AI Reverse-Engineering Engine (`services/ai-engine`)
and Aviral's Orchestration/Sandbox/Frontend (`services/orchestrator`,
`services/android-sandbox`, `apps/web`). Every file was independently
re-verified in this pass — real installs in clean isolated virtualenvs, real
test runs, a real `tsc`/`next build`, real import/construction checks against
the actual FastAPI app object — not just a read-through.

**Current status: 85/85 automated tests passing** (20 ai-engine + 56
orchestrator + 9 android-sandbox), TypeScript compiles clean, Next.js
production build succeeds, and the frozen contract (`contracts.py`) is
byte-identical in substance between both services — verified by diff, not
assumed.

## Fixes applied in this pass

### Critical — would have broken the pipeline at runtime
1. **`docker-compose.local.yml`: `ai-engine` had no volume mount for `/data/apks`.** Added `apk-storage:/data/apks:ro`, matching the pattern already used for `orchestrator` and `android-sandbox`. Without this, every real analysis would fail — orchestrator writes the APK to a shared volume and hands ai-engine a path on it, but ai-engine's container had nothing mounted there.
2. **`android-sandbox/requirements.txt` pinned `androguard==3.4.0a1`**, a years-old alpha whose module layout doesn't match the code's `from androguard.core.apk import APK` (that's Androguard 4.x's structure). Verified the import fails on 3.4.0a1 and succeeds on 4.1.3 — bumped accordingly. This wasn't a rare fallback: the Dockerfile only installs `android-tools-adb`, not `aapt`, so this broken import was the *only* code path that would ever run for package-name extraction.
3. **No route served `/reports/*`.** `stage6_reporting.py` writes files to `/data/reports/`; `tasks.py` stores `report_pdf_url = "/reports/{job_id}.pdf"`; the frontend has a correctly-built download link. Nothing connected them. Added a `StaticFiles` mount in `main.py`.

### Dependency resolution (surfaced only once everything was combined and actually installed together)
4. Adding Gemini support to `analyst_chat.py` triggered a real, hard pip conflict: `fastapi==0.104.1` caps `anyio<4.0.0`, but `google-genai` needs `anyio>=4.8.0` — no version satisfies both. Bumped FastAPI to `0.115.6` (same version already proven working in Part A; none of the FastAPI APIs this code actually uses changed across that range).
5. That cascaded into two more real conflicts, each fixed by bumping the pinned version into the range `google-genai` needs: `httpx` `0.25.2` → `0.28.1`, `websockets` `12.0` → `14.1`.
6. `apps/web/package.json` pinned `next@14.2.5`, which npm flagged as vulnerable. Checked which CVEs actually apply: not the critical RCE (14.x stable confirmed unaffected), but in-range for the Dec-2025 DoS CVEs. Bumped to `14.2.35`, the officially-recommended patch within the same 14.x line — deliberately not the major jump to Next 16 that a generic `npm audit fix --force` would suggest, since that's a breaking change disproportionate to a hackathon timeline and much of what a broad-range audit flags doesn't apply to what 14.2.x actually ships.

### Consistency (given neither of you can pay for API access right now)
7. `analyst_chat.py` only imported `anthropic.Anthropic`, with no fallback — would have been dead on arrival the same way Part A's Stage 3 was before its fix. Added the same `LLM_PROVIDER` pluggable pattern (Gemini via Google AI Studio as the working default, Anthropic ready to flip back to). Also fixed `/api/v1/analyst-chat?job_id=...` (query param) to `/api/v1/jobs/{job_id}/analyst-chat` (path param), matching every other job-scoped endpoint — updated the frontend to match.

### Minor cleanups
8. `android-sandbox`'s compose comment still said "the current implementation is a simulation" — no longer true, updated.
9. `accessibility_hook.js` comment mislabeled event value `32` as `TYPE_WINDOW_CONTENT_CHANGED` — it's actually `TYPE_WINDOW_STATE_CHANGED`. The number itself was already correct (matches the source spec's own illustrative example); only the label was wrong.
10. `models.py` used the legacy `sqlalchemy.ext.declarative.declarative_base` import; moved to the modern `sqlalchemy.orm` path.

### Verified correct, not touched (real bugs already fixed before this pass, confirmed rather than re-broken)
- Redis Pub/Sub cross-process WebSocket delivery (`websocket_manager.py`) — traced through carefully, genuinely correct.
- `requires_manual_review` None-vs-bool fix, analyst-chat's list-vs-int crash fix, JSON-body-vs-query-param fixes elsewhere, the ORM-leak fix in `_serialize_finding` — all read directly, all correctly applied.
- Contract schema — diffed byte-for-byte; only the perspective-flipped comments differ, exactly as designed.

## Folder structure

```
apkshield-final/
├── services/
│   ├── ai-engine/        # Part A — Stages 1-3, Likhitha
│   ├── orchestrator/      # Part B — Stages 4-6 + job orchestration, Aviral
│   └── android-sandbox/   # Part B — Stage 4 dynamic analysis, Aviral
├── apps/
│   └── web/                # Part B — Next.js 14 frontend, Aviral
└── docker-compose.local.yml
```

## Running it

```bash
cp services/ai-engine/.env.example services/ai-engine/.env       # fill in GOOGLE_API_KEY
cp services/orchestrator/.env.example services/orchestrator/.env  # fill in GOOGLE_API_KEY
docker compose -f docker-compose.local.yml --profile full up --build
```

See each service's own README for details specific to that half. See the
manual-steps list from the conversation this project came out of for
everything that still needs a human — none of it was skipped silently,
each item is something this build environment genuinely could not do
(no Docker daemon, no live API keys, no real device for the sandbox, no
route to abuse.ch/MalwareBazaar).
