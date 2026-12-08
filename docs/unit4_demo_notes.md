# Unit 4 System Demonstration Verification Notes

1. **Introduction (0:30 - 1:45):** Show `design/architecture.png` (or Figure 1 from Unit 3) and walk through Modules 1-4.
2. **Environment Setup (1:45 - 3:15):** Show `git branch -a` (`main` and `develop`), `.env.example`, and `uvicorn src.main:app --reload`.
3. **Core Functionalities (3:15 - 5:15):** Run `python src/demo_runner.py` to demonstrate:
   - HTTP 401 rejection on forged HMAC signature (FR-01 / NFR-05).
   - HTTP 202 acceptance, schema normalization, and workstation lightweight profile routing (FR-01, FR-02, NFR-01).
   - Multi-scanner CVE deduplication via deterministic `asset_uuid` and composite risk scoring in the browser dashboard (FR-03, FR-04).
4. **Architecture Alignment (5:15 - 6:30):** Highlight queue decoupling, adapter isolation, and security-by-design controls.
