"""Automated local test runner for Unit 7 verification (MSIT-5910)."""
import hashlib
import hmac
import json
import os

from fastapi.testclient import TestClient
from src.main import app

SECRET = os.getenv("WEBHOOK_HMAC_SECRET", "dev-secret-key").encode("utf-8")
client = TestClient(app)


def sign(body: bytes) -> str:
    return hmac.new(SECRET, body, hashlib.sha256).hexdigest()


def run_demo():
    # 1. Valid workstation onboarding
    payload = json.dumps({
        "asset_uuid": "ws-001",
        "hostname": "BRANCH-LP-01",
        "asset_type": "workstation",
        "criticality_weight": 1.3,
    }).encode("utf-8")
    r1 = client.post("/webhooks/onboarding", content=payload, headers={"x-hub-signature": sign(payload)})
    print("Onboarding:", r1.status_code, r1.json())

    # 2. Overlapping ManageEngine + Sophos CVE findings (deduplicated)
    client.post("/findings", json={"asset_uuid": "ws-001", "cve_id": "CVE-2026-1042", "cvss_score": 9.8, "scanner": "ManageEngine"})
    f2 = client.post("/findings", json={"asset_uuid": "ws-001", "cve_id": "CVE-2026-1042", "cvss_score": 9.8, "scanner": "Sophos"})
    print("Merged finding:", f2.status_code, f2.json())

    # 3. Read-only triage queue
    print("Triage:", client.get("/triage").json())


if __name__ == "__main__":
    run_demo()
