# apps/web — APKShield frontend (Next.js 14)

Upload flow, live pipeline view (WebSocket-driven), risk gauge, evidence
board, AI analyst chat, and four-state incident controls.

## Local dev

```bash
npm install
cp .env.local.example .env.local   # point at your local orchestrator
npm run dev
```

## Routes

- `/` — upload an APK, redirects to `/jobs/[jobId]` on success.
- `/jobs/[jobId]` — everything else: live pipeline stage tracker
  (subscribes to `ws://.../ws/jobs/{jobId}`), risk gauge, evidence board,
  incident state controls, report/IOC download links once available, and
  the evidence-grounded AI analyst chat.

## Talking to the orchestrator

`lib/api.ts` is the only place that knows the orchestrator's routes and
request shapes. Two of them are intentionally JSON-body POSTs
(`/api/v1/jobs/{job_id}/incident-state`, `/api/v1/jobs/{job_id}/analyst-chat`) — the
delivered orchestrator originally took these as bare function parameters,
which FastAPI binds as query parameters rather than body fields; see the
orchestrator-side fix in `main.py`. This client posts to the *fixed*
shapes.

## What's verified vs. not

The web build is not verified. There is no `package-lock.json` in this
repository, so `npm ci` fails, and CI has no web job. An actual live run
against a running orchestrator + WebSocket stream is also not verified: it
needs the full docker compose stack. Test both paths before a demo.
