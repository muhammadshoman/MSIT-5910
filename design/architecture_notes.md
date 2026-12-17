# Hybrid Vulnerability Orchestrator — Architecture & Milestone Notes

- **Module 1 (Onboarding Ingestion):** HMAC-SHA256 signature check (`verify_hmac`) and Pydantic payload validation (`OnboardingWebhook`).
- **Module 2 (Scan Dispatch):** Environment-aware scan profile selection (`select_scan_profile`) and dispatch latency recording.
- **Module 3 (Deduplication & Triage):** Canonical `asset_uuid:cve_id` deduplication, sorted unique scanner merging, and weighted composite scoring (`cvss_score * criticality_weight`).
- **Module 4 (Triage Dashboard & Version Control):** HTML triage dashboard (`GET /`) and Git repository tracking (`main`, `develop`, feature branches, and tags `v0.1.0-arch` through `v0.4.0-release`).
