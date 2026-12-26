# Review notes (from the earlier combined build, edited)

These notes come from the earlier combined build of this prototype. They were
edited to remove claims that cannot be verified from this repository.

## What was done in that pass

- Combined the AI engine (Stages 1-3) with the orchestrator, android-sandbox
  and web app into one project.
- Added the missing `/data/apks` read-only volume mount for `ai-engine` in
  `docker-compose.local.yml`.
- Bumped `androguard` from 3.4.0a1 to 4.1.3 in the android-sandbox
  requirements (the code imports `androguard.core.apk`, which is the 4.x path).
- Added a `StaticFiles` mount for `/reports` in the orchestrator.
- Resolved dependency pins: FastAPI 0.115.6, httpx 0.28.1, websockets 14.1,
  google-genai in both services.
- Added the Gemini provider option to `analyst_chat.py` (default provider
  `gemini`, model `gemini-2.5-flash`; Anthropic optional).
- Moved the analyst-chat route to `/api/v1/jobs/{job_id}/analyst-chat`.
- Fixed a comment label in `frida_hooks/accessibility_hook.js` and a legacy
  SQLAlchemy import in `models.py`.

## Test counts

At the time of that pass the three Python suites had 85 tests (20 ai-engine,
56 orchestrator, 9 android-sandbox). Later commits replaced tautological tests
and added new tests. The current count is 103 (20 + 74 + 9). Run `make test`
to check.

## Verified at the time / not verified

- `contracts.py` differs between ai-engine and orchestrator only in comments
  (checked with a diff).
- Docker build and `docker compose` were not run.
- Live LLM calls were not made (no keys); provider paths use mocks.
- Threat-intel sync against abuse.ch was not run.
- The web app (`apps/web`) build was not verified. There is no
  `package-lock.json` in this repository, so `npm ci` fails, and CI has no
  web job.

## Network isolation (corrected)

The compose network is NOT isolated. `docker-compose.local.yml` uses a normal
bridge network with outbound access. The earlier note that called the sandbox
"network-isolated" was wrong. Analyse real samples only inside an isolated VM.

## Prompt-injection handling (corrected)

Untrusted decompiled code is placed inside a `<code_artifact>` block and the
system prompt marks it as untrusted data (tested). Automatic injection
detection is not implemented; `prompt_injection_flags` stays empty.

## Folder structure

```
services/ai-engine/        Stages 1-3, threat-intel storage, tests
services/orchestrator/     Stages 5-6, job API, Celery tasks, analyst chat
services/android-sandbox/  Stage 4 Frida/ADB sandbox
apps/web/                  Next.js frontend
docker-compose.local.yml   Local stack (not tested with Docker)
```

## Running it

See the root `README.md`. Copy each `.env.example` to `.env`, fill in the
keys, then run `docker compose -f docker-compose.local.yml --profile full up
--build` (not tested in the build environment).
