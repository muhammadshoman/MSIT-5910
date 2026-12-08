# Hybrid-Cloud Automated Vulnerability Detection Orchestrator

Automated, event-driven vulnerability detection pipeline linking Microsoft Entra ID and MDM onboarding triggers to hybrid-cloud vulnerability scanners, deterministic CVE deduplication, and a read-only triage dashboard.

## Repository Structure
- `src/`: FastAPI ingestion gateway, HMAC verifier, async queue worker, deterministic CVE deduplicator, and triage UI.
- `design/`: Canonical JSON event schemas (`onboarding_event.schema.json`) and system architecture diagrams.
- `docs/`: Functional/Non-Functional Requirements (FR/NFR) matrix and Unit 4 demo verification notes.

## Quick Start (Unit 4 Demo Setup)
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r src/requirements.txt
export WEBHOOK_HMAC_SECRET="demo-secret-key-change-me"
uvicorn src.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000/` in your browser for the read-only Triage Dashboard, or run `python src/demo_runner.py` in a second terminal to simulate invalid HMAC rejection, valid Entra ID/MDM onboarding triggers, and duplicate CVE consolidation.
