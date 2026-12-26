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
(`/api/v1/jobs/{job_id}/incident-state`, `/api/v1/analyst-chat`) — the
delivered orchestrator originally took these as bare function parameters,
which FastAPI binds as query parameters rather than body fields; see the
orchestrator-side fix in `main.py`. This client posts to the *fixed*
shapes.

## What's verified vs. not

`npx tsc --noEmit` and `npm run build` both pass clean in this review (see
the top-level review notes) — the app compiles and every page renders.
What is **not** verified here: an actual live run against a running
orchestrator + WebSocket stream, since that requires the full docker
compose stack up. Test that path before demo day.
