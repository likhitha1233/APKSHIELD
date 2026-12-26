"""
Celery configuration and application setup.
"""

from celery import Celery
import os

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")

celery_app = Celery(
    "orchestrator",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["app.tasks"]
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=30 * 60,  # 30 minutes
    task_soft_time_limit=25 * 60,  # 25 minutes
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=50,
)

# Celery Beat schedule for periodic tasks
celery_app.conf.beat_schedule = {
    "reaper-stuck-jobs": {
        "task": "app.tasks.reaper_stuck_jobs",
        "schedule": 60.0,  # Run every 60 seconds
    },
    "sla-escalation-check": {
        "task": "app.tasks.sla_escalation_check",
        "schedule": 60.0,  # Run every 60 seconds
    },
}
