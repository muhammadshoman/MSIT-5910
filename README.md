# Hybrid Vulnerability Orchestrator (MSIT 5910)

Event-driven prototype for ingesting signed onboarding webhooks, selecting environment-scoped vulnerability scan profiles, deduplicating multi-scanner CVE findings, and displaying prioritized triage metrics.

## Repository Layout
- `src/main.py` — FastAPI application, SQLite schema, HMAC verification, scan profile routing, CVE deduplication, and triage dashboard.
- `src/demo_runner.py` — End-to-end validation script for signature rejection, signed onboarding, and alert deduplication.
- `src/requirements.txt` — Python dependencies.
- `tests/test_orchestrator.py` — PyTest unit tests for signature checks, profile routing, schema validation, and deduplication.
- `design/architecture_notes.md` — Module design summary.
- `docs/unit4_demo_notes.md` — Local execution instructions.

## Quick Start (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r src\requirements.txt
uvicorn src.main:app --reload --host 127.0.0.1 --port 8000
```
