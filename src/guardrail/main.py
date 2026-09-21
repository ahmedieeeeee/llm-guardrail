"""
LLM Guardrail — main application entry point.
"""

from pathlib import Path

from fastapi import FastAPI
from pydantic import BaseModel

from guardrail.layers.signature import SignatureDetector

# Resolve the policy path relative to the project root.
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
POLICY_PATH = PROJECT_ROOT / "policies" / "injection_rules.yaml"

app = FastAPI(
    title="LLM Guardrail",
    description="Defense-in-depth guardrail proxy for LLM security",
    version="0.1.0",
)

# Instantiate the detector at startup. It loads the YAML policy once.
detector = SignatureDetector(POLICY_PATH)


class InspectRequest(BaseModel):
    """A request to inspect text for potential prompt injection."""

    content: str


class RuleMatchInfo(BaseModel):
    """Details about a matched rule."""

    rule_id: str
    severity: str
    description: str


class InspectResponse(BaseModel):
    """The result of inspecting text."""

    allowed: bool
    reason: str
    matches: list[RuleMatchInfo] = []


@app.get("/")
async def root() -> dict[str, str]:
    """Health check endpoint."""
    return {
        "service": "llm-guardrail",
        "status": "running",
        "version": "0.1.0",
    }


@app.get("/health")
async def health() -> dict[str, str]:
    """Kubernetes-style health probe."""
    return {"status": "ok"}


@app.post("/inspect", response_model=InspectResponse)
async def inspect(request: InspectRequest) -> InspectResponse:
    """Inspect incoming text for prompt injection patterns."""
    result = detector.scan(request.content)

    if result.matched:
        return InspectResponse(
            allowed=False,
            reason=f"Blocked by signature layer ({result.highest_severity} severity)",
            matches=[
                RuleMatchInfo(
                    rule_id=m.rule_id,
                    severity=m.severity,
                    description=m.description,
                )
                for m in result.matches
            ],
        )

    return InspectResponse(
        allowed=True,
        reason="No detection layers matched",
    )