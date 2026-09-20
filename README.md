# LLM Guardrail

> Defense-in-depth guardrail proxy for detecting and blocking prompt injection attacks in LLM RAG pipelines.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Status](https://img.shields.io/badge/status-in%20development-orange.svg)](#status)

## Why this project exists

Prompt injection is the **#1 risk** in the [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/). Existing solutions either:

- Only check user input — **misses indirect injection** via retrieved documents
- Hardcode rules — **no governance, no auditability**
- Lack quantified benchmarks — **no way to prove they work**

This project addresses all three.

## Status

🚧 **In active development**

- [ ] Vulnerable RAG application (attack target)
- [ ] Guardrail proxy skeleton (FastAPI)
- [ ] Layer 1: Input normalization
- [ ] Layer 2: Signature-based detection
- [ ] Layer 3: Semantic detection
- [ ] Layer 4: LLM-as-judge
- [ ] Layer 5: Canary token detection
- [ ] Layer 6: Output sanitization
- [ ] Automated red-team loop
- [ ] Benchmark report

## Threat Model

Aligned with:

- **[OWASP LLM Top 10 (2025)](https://genai.owasp.org/llm-top-10/)** — LLM01: Prompt Injection
- **[MITRE ATLAS](https://atlas.mitre.org/)** — AML.T0051 (LLM Prompt Injection)

## License

MIT — see [LICENSE](LICENSE)