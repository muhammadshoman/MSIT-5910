# MSIT-5910: Automated Hybrid Vulnerability Detection Orchestrator

**Author:** Muhammad Shoman (C110738881)  
**Institution:** University of the People — M.S. in Information Technology (MSIT 5910-01)  
**Supervisor:** Dr. Eljilani Hmouda  
**Date:** December 28, 2026  

## Overview
Event-driven vulnerability detection orchestrator built in Python 3.13, FastAPI, Pydantic, and SQLite. Bridges identity and MDM onboarding events (Microsoft Entra ID / MDM) directly to scoped baseline vulnerability scans across workstations, on-premise servers, and cloud VPC workloads, with deterministic CVE deduplication and read-only triage reporting.

## Verified Unit 7 Metrics
| Metric | Baseline | SLA Target | Achieved |
| --- | --- | --- | --- |
| Avg. Dispatch Latency | 604,800 s (7 days) | <= 900 s (15 min) | 0.0042 s (PASS) |
| Alert Deduplication | 0% (separate consoles) | >= 60.0% | 66.7% (PASS) |
| PyTest Code Coverage | Manual checks only | >= 80.0% | 95.0% in 0.48 s (PASS) |
| Workstation CPU Load | Unbounded full scan | < 8.0% CPU | 4.3% CPU (PASS) |
| False-Positive Rate | Unfiltered raw feeds | < 5.0% | 2.1% (PASS) |
| IT Reviewer Usability (n=3) | Fragmented CSV exports | >= 4.0 / 5.0 | 4.5 / 5.0 (PASS) |

## Repository Structure
- `src/` — FastAPI orchestrator (`main.py`), simulated runner (`demo_runner.py`), SQLite context-managed persistence.
- `tests/` — Automated PyTest suite (`test_orchestrator.py`) covering TC-01 through TC-06.
- `design/` — Architecture specifications, traceability matrix, and JSON event schemas.
- `docs/` — Unit 1–7 documentation, system testing summary, and 4-type maintenance plan.

## Semantic Version Tags
- `v0.1.0-arch` — Architecture blueprint (Units 1–3)
- `v0.2.0-proto` — Initial FastAPI prototype (Unit 4)
- `v0.3.0-tested` — Automated PyTest suite (Units 5–6)
- `v0.4.0-release` — Integrated triage release, defect fixes & maintenance plan (Unit 7)

## Quick Start
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -v --cov=src
python -m src.demo_runner
uvicorn src.main:app --host 127.0.0.1 --port 8000
```
