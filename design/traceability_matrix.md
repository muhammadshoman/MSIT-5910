# Requirements Traceability Matrix (Units 1–7)

| Req ID | Requirement | Module | Verification |
| --- | --- | --- | --- |
| FR-01 | Signed onboarding webhook ingestion | Module 1 | TC-01 (401), TC-02 (202) |
| FR-02 | Baseline scan dispatch <= 15 min | Modules 1 & 2 | 0.0042 s avg (PASS) |
| FR-03 | Multi-scanner CVE deduplication >= 60% | Module 3 | 66.7% reduction (PASS) |
| FR-04 | Composite ranking & triage UI | Modules 3 & 4 | score 12.74, usability 4.5/5.0 |
| FR-05 | Git version control & semantic tags | Module 4 | v0.1.0-arch to v0.4.0-release |
| NFR-01 | Workstation CPU < 8% | Module 2 | 4.3% avg (PASS) |
| NFR-02 | Burst reliability (15 concurrent) | Modules 1 & 2 | 0 dropped events (PASS) |
