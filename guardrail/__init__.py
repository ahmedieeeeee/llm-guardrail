"""LLM prompt-injection guardrail.

A small, dependency-free core detector (normalization + signature rules +
risk scoring + canary leakage checks) mapping to OWASP LLM Top 10 LLM01
and MITRE ATLAS AML.T0051. See ``app.py`` for the optional FastAPI proxy.
"""

from .detector import (
    MITRE_ATLAS_AML_T0051,
    OWASP_LLM01,
    Finding,
    PromptInjectionDetector,
    Rule,
    ScanResult,
    embed_canary,
    generate_canary,
    load_rules,
)
from .normalize import DecodedVariant, NormalizedText, normalize, normalize_text

__all__ = [
    "MITRE_ATLAS_AML_T0051",
    "OWASP_LLM01",
    "DecodedVariant",
    "Finding",
    "NormalizedText",
    "PromptInjectionDetector",
    "Rule",
    "ScanResult",
    "embed_canary",
    "generate_canary",
    "load_rules",
    "normalize",
    "normalize_text",
]

__version__ = "0.1.0"
