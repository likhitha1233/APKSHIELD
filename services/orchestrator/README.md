# Orchestrator Service

The orchestrator is the central coordination service for APKShield, managing the complete job lifecycle from submission to reporting.

## Overview

The orchestrator:
- Accepts APK submissions via HTTP API
- Dispatches jobs to the AI Engine (Part A) and Android sandbox (Part B)
- Manages Celery-based async task orchestration
- Persists all job data in PostgreSQL
- Consolidates risk scores from AI and sandbox results
- Generates PDF reports and JSON IOC exports
- Provides WebSocket endpoints for real-time status updates
- Hosts the evidence-grounded AI analyst chat feature

## Architecture

### Components

- **FastAPI Application** (`app/main.py`): HTTP API and WebSocket server
- **Celery Tasks** (`app/tasks.py`): Async job processing pipeline
- **Database Models** (`app/models.py`): SQLAlchemy ORM models
- **Scoring Logic** (`app/stage5_scoring.py`): Risk score consolidation
- **Report Generation** (`app/stage6_reporting.py`): PDF and IOC export
- **Analyst Chat** (`app/analyst_chat.py`): Evidence-grounded Q&A
- **WebSocket Manager** (`app/websocket_manager.py`): Real-time updates
- **Frozen Contract** (`app/contracts.py`): Integration schema with Part A

### Job Lifecycle

```
QUEUED → STAGE_1_INGESTION → STAGE_2_DECOMPILATION → STAGE_3_AI_ANALYSIS 
→ STAGE_4_SANDBOX → STAGE_5_SCORING → STAGE_6_REPORTING → COMPLETED
```

Side exits:
- `FAILED`: Any stage can fail
- `ESCALATED_MANUAL_REVIEW`: Triggered by MEDIUM severity or analysis issues

## API Endpoints

### Public API

- `POST /api/v1/submit` - Submit APK for analysis
- `GET /api/v1/jobs/{job_id}` - Get job status and results
- `POST /api/v1/jobs/{job_id}/incident-state` - Update incident state
- `POST /api/v1/jobs/{job_id}/analyst-chat` - Evidence-grounded AI analyst chat
- `WS /ws/jobs/{job_id}` - WebSocket for real-time updates

### Internal API

- `POST /internal/v1/callback` - AI Engine callback (Part A → Part B)
- `GET /health` - Health check

## Environment Variables

```bash
DATABASE_URL=postgresql://apkshield:apkshield@postgres:5432/apkshield
REDIS_URL=redis://redis:6379/0
AI_ENGINE_URL=http://ai-engine:8001
AI_ENGINE_CALLBACK_URL=http://orchestrator:8000/internal/v1/callback
SANDBOX_SERVICE_URL=http://android-sandbox:8002
ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxxxxxxxxxx
CLAUDE_MODEL_ID=claude-sonnet-5
SLA_ESCALATION_HOURS=4
```

## Running Locally

### With Docker

```bash
docker-compose -f docker-compose.local.yml up orchestrator
```

### Without Docker (Development)

```bash
# Install dependencies
pip install -r requirements.txt

# Set environment variables
export DATABASE_URL="postgresql://localhost:5432/apkshield"
export REDIS_URL="redis://localhost:6379/0"

# Run database migrations
python -c "from app.database import init_db; init_db()"

# Start FastAPI server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# Start Celery worker (in another terminal)
celery -A app.celery_app worker --loglevel=info

# Start Celery beat (in another terminal)
celery -A app.celery_app beat --loglevel=info
```

## Testing

```bash
# Run all tests
pytest

# Run specific test file
pytest tests/test_scoring.py

# Run with coverage
pytest --cov=app tests/
```

### Test Coverage

- `test_contracts.py` - Schema validation and fixture conformance
- `test_scoring.py` - Stage 5 scoring logic with boundary tests
- `test_pipeline.py` - End-to-end pipeline with fixtures
- `test_incident_state.py` - Incident state machine transitions
- `test_websocket.py` - WebSocket endpoint and broadcast (TestClient)
- `test_reporting_and_chat.py` - Report/IOC building and analyst-chat helpers (mocked LLM)

The incident-state and websocket tests run the real FastAPI app with a temporary SQLite database set through `DATABASE_URL`.

## Key Features

### Risk Scoring

Deterministic scoring combining AI (0-75) and sandbox (0-25) results:
- **CRITICAL** (70-100): Immediate alert
- **HIGH** (40-69): Analyst review queue
- **MEDIUM** (20-39): Human review trigger (always)
- **LOW** (0-19): No action required

### Failure Mode Handling

Robust handling of edge cases:
- Hash misses (zero-day): Continue normally
- Decompilation failure: Flag for manual review
- Low confidence: Minimum MEDIUM classification
- AI Engine unreachable: Mark FAILED, escalate

### SLA Escalation

Critical alerts auto-escalate after 4 hours (configurable via `SLA_ESCALATION_HOURS`).

### Data handling

- APK binaries are deleted after report generation
- Decompiled code and findings are sent to the configured LLM provider
- The compose network is NOT isolated: it is a normal bridge network

## Integration with Part A

The orchestrator calls Part A's AI Engine via the frozen contract in `app/contracts.py`:

1. **Submit**: `POST {AI_ENGINE_URL}/internal/v1/analyze` with `AnalyzeRequest`
2. **Callback**: Part A calls `POST /internal/v1/callback` with `AIEngineResult`
3. **Fallback**: Celery Beat polls `GET {AI_ENGINE_URL}/internal/v1/analyze/{job_id}`

The contract is byte-identical in both codebases to ensure compatibility.

## Troubleshooting

### Celery tasks not executing

Check Celery worker logs:
```bash
docker-compose -f docker-compose.local.yml logs celery-worker
```

### Database connection issues

Ensure PostgreSQL is running and accessible:
```bash
docker-compose -f docker-compose.local.yml ps postgres
```

### AI Engine callback not received

Check AI Engine logs and network connectivity:
```bash
docker-compose -f docker-compose.local.yml logs ai-engine
```

Use the Celery Beat reaper task as fallback.

## Development Notes

- The orchestrator owns 100% of the PostgreSQL schema
- Never modify `services/ai-engine/` - that belongs to Part A
- All contract changes must be agreed by both teams
- Use fixture-driven development before Part A integration
