"""
Mock AI Engine server for testing the orchestrator without the real AI Engine.
This stub serves the fixture data for the three test scenarios.
"""

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import json
from pathlib import Path
from typing import Optional
import sys

# Import the contract to ensure type compatibility
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))
from contracts import AnalyzeRequest, AnalyzeAccepted, AIEngineResult

app = FastAPI(title="Mock AI Engine", version="1.0.0")

# Load fixtures
FIXTURES_DIR = Path(__file__).parent / "fixtures"

fixtures = {
    "fixture-critical-001": None,
    "fixture-clean-002": None,
    "fixture-escalated-003": None,
}

for job_id, fixture_file in [
    ("fixture-critical-001", "ai_result_critical_dogerat.json"),
    ("fixture-clean-002", "ai_result_clean_legit_app.json"),
    ("fixture-escalated-003", "ai_result_escalated_failed.json"),
]:
    with open(FIXTURES_DIR / fixture_file) as f:
        fixtures[job_id] = json.load(f)


@app.post("/internal/v1/analyze")
async def analyze(request: AnalyzeRequest) -> AnalyzeAccepted:
    """Accept an analysis request and return 202 immediately."""
    # In a real scenario, this would trigger async processing
    # For the mock, we'll just accept it
    return AnalyzeAccepted(job_id=request.job_id, accepted=True)


@app.get("/internal/v1/analyze/{job_id}")
async def get_analysis(job_id: str) -> AIEngineResult:
    """Return the fixture result for a given job_id."""
    if job_id not in fixtures:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found in fixtures")
    
    fixture_data = fixtures[job_id]
    return AIEngineResult(**fixture_data)


@app.get("/internal/v1/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy"}


def main():
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)


if __name__ == "__main__":
    main()
