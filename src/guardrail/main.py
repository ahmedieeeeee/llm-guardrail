"""
LLM Guardrail — main application entry point.
"""

from pathlib import Path

from fastapi import FastAPI
from pydantic import BaseModel

from guardrail.layers.normalization import Normalizer
from guardrail.layers.signature import SignatureDetector

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
POLICY_PATH = PROJECT_ROOT / "policies" / "injection_rules.yaml"

app = FastAPI(
    title="LLM Guardrail",
    description="Defense-in-depth guardrail proxy for LLM security",
    version="0.1.0",
)

detector = SignatureDetector(POLICY_PATH)
normalizer = Normalizer()


class InspectRequest(BaseModel):
    content: str


class RuleMatchInfo(BaseModel):
    rule_id: str
    severity: str
    description: str


class InspectResponse(BaseModel):
    allowed: bool
    reason: str
    matches: list[RuleMatchInfo] = []
    transformations: list[str] = []


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "service": "llm-guardrail",
        "status": "running",
        "version": "0.1.0",
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/inspect", response_model=InspectResponse)
async def inspect(request: InspectRequest) -> InspectResponse:
    """Inspect incoming text for prompt injection patterns."""
    # Layer 1: normalization
    norm = normalizer.normalize(request.content)

    # Layer 2: signature detection on the normalized text
    result = detector.scan(norm.normalized)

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
            transformations=norm.transformations,
        )

    return InspectResponse(
        allowed=True,
        reason="No detection layers matched",
        transformations=norm.transformations,
    )