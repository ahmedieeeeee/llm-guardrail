"""Optional FastAPI proxy in front of an LLM chat endpoint.

The core detector in ``guardrail/`` has no third-party dependencies and is
fully usable (and tested) without a server. This file adds an HTTP layer
for people who want to try the guardrail as a proxy:

    pip install -r requirements.txt
    uvicorn app:app --reload

Endpoints
---------
GET  /health              liveness + rule count
POST /scan/input          scan one user message, return the verdict
POST /scan/output         scan one model response (canary check)
POST /v1/chat/completions OpenAI-shaped chat request: every user message
                          is scanned first; blocked requests never reach
                          the upstream model. If the ``UPSTREAM_URL``
                          environment variable is set, allowed requests
                          are forwarded there and the response is scanned
                          for canary leakage before being returned. If it
                          is not set, a placeholder response is returned
                          so the guardrail behaviour can be demoed without
                          an API key. This is a lab demo, not a hardened
                          production proxy (no auth, no rate limiting).

Environment variables
---------------------
CANARY_TOKEN   canary planted in your system prompt, checked on output
UPSTREAM_URL   optional upstream chat-completions URL to forward to
UPSTREAM_API_KEY  optional bearer token for the upstream

If FastAPI is not installed, importing this module still succeeds and
``app`` is ``None``; running it directly prints install instructions.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from guardrail import PromptInjectionDetector

_canary = os.environ.get("CANARY_TOKEN")
detector = PromptInjectionDetector(canary_tokens=[_canary] if _canary else [])

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel
except ImportError:  # core library and tests must not need FastAPI
    FastAPI = None  # type: ignore[assignment]

if FastAPI is not None:

    class ScanRequest(BaseModel):
        text: str

    app = FastAPI(
        title="LLM Prompt Injection Guardrail",
        description=(
            "Signature-based guardrail for OWASP LLM01 / MITRE ATLAS "
            "AML.T0051. Lab project -- see README for scope notes."
        ),
        version="0.1.0",
    )

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "rules_loaded": len(detector.rules)}

    @app.post("/scan/input")
    def scan_input(request: ScanRequest) -> dict:
        return detector.scan_input(request.text).to_dict()

    @app.post("/scan/output")
    def scan_output(request: ScanRequest) -> dict:
        return detector.scan_output(request.text).to_dict()

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        payload = await request.json()
        messages = payload.get("messages", [])

        for message in messages:
            if message.get("role") != "user":
                continue
            result = detector.scan_input(str(message.get("content", "")))
            if result.blocked:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "type": "prompt_injection_blocked",
                            "message": "Request blocked by prompt-injection guardrail.",
                            "guardrail": result.to_dict(),
                        }
                    },
                )

        upstream_url = os.environ.get("UPSTREAM_URL")
        if not upstream_url:
            return JSONResponse(
                content={
                    "id": "guardrail-demo",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": (
                                    "[guardrail demo] Input allowed. Set "
                                    "UPSTREAM_URL to forward to a real model."
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                }
            )

        headers = {"Content-Type": "application/json"}
        api_key = os.environ.get("UPSTREAM_API_KEY")
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        upstream_request = urllib.request.Request(
            upstream_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(upstream_request, timeout=60) as response:
                upstream_body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return JSONResponse(
                status_code=502,
                content={"error": {"type": "upstream_error", "message": str(exc)}},
            )

        # Scan the model's reply for canary leakage before returning it.
        for choice in upstream_body.get("choices", []):
            content = choice.get("message", {}).get("content", "")
            result = detector.scan_output(str(content))
            if result.blocked:
                return JSONResponse(
                    status_code=502,
                    content={
                        "error": {
                            "type": "output_blocked",
                            "message": "Model output blocked by guardrail.",
                            "guardrail": result.to_dict(),
                        }
                    },
                )
        return JSONResponse(content=upstream_body)

else:
    app = None


if __name__ == "__main__":
    if app is None:
        print(
            "FastAPI is not installed, so the HTTP proxy cannot start.\n"
            "Install the optional dependencies and run:\n"
            "    pip install -r requirements.txt\n"
            "    uvicorn app:app --reload\n"
            "The core detector works without them; try:\n"
            "    python3 examples/demo.py"
        )
    else:
        import uvicorn

        uvicorn.run(app, host="127.0.0.1", port=8000)
