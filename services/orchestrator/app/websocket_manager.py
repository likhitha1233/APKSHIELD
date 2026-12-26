"""
WebSocket connection manager for real-time job status updates.

ORIGINAL BUG: `active_connections` was kept as a plain in-process dict, and
`broadcast()` only ever wrote into that dict. That's fine when the caller
runs in the same process as the WebSocket server, but `broadcast()` is also
called from Celery task functions (tasks.py) - which run in separate worker
processes with their own, empty copy of this module's `manager` singleton.
A dict in the FastAPI process is invisible to a Celery worker process, so
almost every real status transition (which happens inside a Celery task)
never reached a connected browser.

FIX: two delivery paths, both inside `broadcast()`:
  1. Direct, synchronous delivery to any WebSocket connections held locally
     by *this* process. This is the fast path, needs no external service,
     and is what makes this module testable/usable with zero setup (unit
     tests, or a single-process dev run).
  2. Best-effort publish to a Redis Pub/Sub channel, so that a *different*
     process holding connections for the same job_id (typically the
     FastAPI process, when the publisher is a Celery worker) also delivers
     it. Each manager instance tags its own publishes with an origin id and
     ignores its own echo, so a process is never double-delivered a message
     it already handled locally.

If Redis is unreachable (not configured, down, or simply absent in a test
environment), the publish step logs and moves on - it never raises, and it
never blocks local delivery, which happens first regardless.
"""

import asyncio
import json
import os
import uuid
from typing import Dict, List

from fastapi import WebSocket

try:
    import redis.asyncio as aioredis
except ImportError:  # pragma: no cover - redis is a hard dependency in requirements.txt
    aioredis = None

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
CHANNEL_PREFIX = "apkshield:job:"


class ConnectionManager:
    """Manages WebSocket connections for job status broadcasts, fanning out
    across processes via Redis Pub/Sub when Redis is available."""

    def __init__(self):
        # job_id -> list of WebSocket connections held by THIS process
        self.active_connections: Dict[str, List[WebSocket]] = {}
        self._instance_id = uuid.uuid4().hex
        self._redis = None
        self._redis_init_failed = False
        self._pubsub_tasks: Dict[str, asyncio.Task] = {}

    async def _get_redis(self):
        if aioredis is None or self._redis_init_failed:
            return None
        if self._redis is None:
            try:
                self._redis = aioredis.from_url(
                    REDIS_URL, decode_responses=True, socket_connect_timeout=2
                )
            except Exception as e:
                print(f"[websocket_manager] could not init redis client: {e}")
                self._redis_init_failed = True
                return None
        return self._redis

    async def connect(self, websocket: WebSocket, job_id: str):
        """Accept a WebSocket connection for a specific job and make sure
        this process is subscribed to that job's Redis channel (for
        messages published by other processes, e.g. Celery workers)."""
        await websocket.accept()
        self.active_connections.setdefault(job_id, []).append(websocket)

        if job_id not in self._pubsub_tasks:
            task = asyncio.create_task(self._subscribe_loop(job_id))
            self._pubsub_tasks[job_id] = task

    def disconnect(self, websocket: WebSocket, job_id: str):
        """Remove a WebSocket connection."""
        if job_id in self.active_connections:
            if websocket in self.active_connections[job_id]:
                self.active_connections[job_id].remove(websocket)
            if not self.active_connections[job_id]:
                del self.active_connections[job_id]
                task = self._pubsub_tasks.pop(job_id, None)
                if task:
                    task.cancel()

    async def _deliver_local(self, job_id: str, message: dict):
        for connection in list(self.active_connections.get(job_id, [])):
            try:
                await connection.send_json(message)
            except Exception:
                self.disconnect(connection, job_id)

    async def broadcast(self, job_id: str, message: dict):
        """Send a status update for a job. Safe to call from any process:
        delivers to any connections held locally right away, and best-effort
        publishes to Redis so other processes' connections get it too."""
        # 1. Local delivery - always happens, needs nothing external.
        await self._deliver_local(job_id, message)

        # 2. Cross-process fan-out via Redis - best effort.
        redis_client = await self._get_redis()
        if redis_client is None:
            return
        try:
            envelope = {"_origin": self._instance_id, "payload": message}
            await redis_client.publish(f"{CHANNEL_PREFIX}{job_id}", json.dumps(envelope))
        except Exception as e:
            print(f"[websocket_manager] redis publish failed for job {job_id}: {e}")

    async def _subscribe_loop(self, job_id: str):
        """Runs inside whichever process is holding sockets for this job:
        listens on the job's Redis channel and delivers anything published
        by ANOTHER process's manager instance to our local sockets."""
        redis_client = await self._get_redis()
        if redis_client is None:
            return
        try:
            pubsub = redis_client.pubsub()
            await pubsub.subscribe(f"{CHANNEL_PREFIX}{job_id}")
        except Exception as e:
            print(f"[websocket_manager] redis subscribe failed for job {job_id}: {e}")
            return

        try:
            async for raw in pubsub.listen():
                if raw["type"] != "message":
                    continue
                try:
                    envelope = json.loads(raw["data"])
                except (TypeError, ValueError):
                    continue
                if envelope.get("_origin") == self._instance_id:
                    continue  # we already delivered this locally in broadcast()
                await self._deliver_local(job_id, envelope.get("payload", {}))
        except asyncio.CancelledError:
            pass
        except Exception as e:
            print(f"[websocket_manager] subscribe loop error for job {job_id}: {e}")
        finally:
            try:
                await pubsub.unsubscribe(f"{CHANNEL_PREFIX}{job_id}")
                await pubsub.close()
            except Exception:
                pass


manager = ConnectionManager()
