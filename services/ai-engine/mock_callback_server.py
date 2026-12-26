"""Five-line mock callback receiver -- proves the analyze -> callback loop
end-to-end without needing the orchestrator (Part B) to exist yet. Matches
what Document 1, Section 6 asks Likhitha to ship for standalone testing."""
from fastapi import FastAPI, Request
import uvicorn

app = FastAPI()
received = []


@app.post("/mock-callback")
async def mock_callback(request: Request):
    body = await request.json()
    received.append(body)
    print("=== MOCK CALLBACK RECEIVED ===")
    print("status:", body.get("status"))
    print("error_message:", body.get("error_message"))
    print("decompilation_status:", body.get("decompilation_status"))
    return {"ok": True}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9001, log_level="warning")
