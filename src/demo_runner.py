import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
import requests

BASE_URL = os.getenv("ORCHESTRATOR_URL", "http://127.0.0.1:8000")
SECRET = os.getenv("WEBHOOK_HMAC_SECRET", "demo-secret-key-change-me").encode("utf-8")


def sign(body_bytes: bytes) -> str:
    return "sha256=" + hmac.new(SECRET, body_bytes, hashlib.sha256).hexdigest()


def main():
    print("--- STEP 1: Testing Invalid HMAC Signature Rejection (Module 1) ---")
    event_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "asset_uuid": "uuid-win11-014",
        "hostname": "WS-OW-014",
        "ip_address": "10.20.1.14",
        "environment": "workstation",
        "source": "mdm_enrollment",
        "criticality_weight": 1.3,
    }
    raw = json.dumps(event_payload).encode("utf-8")
    bad_resp = requests.post(
        f"{BASE_URL}/api/v1/webhooks/onboarding",
        data=raw,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=invalid"},
        timeout=10,
    )
    print(f"Invalid HMAC Response: HTTP {bad_resp.status_code} -> {bad_resp.json()}\n")

    print("--- STEP 2: Sending Valid Signed Entra ID / MDM Onboarding Webhook (Modules 1 & 2) ---")
    good_resp = requests.post(
        f"{BASE_URL}/api/v1/webhooks/onboarding",
        data=raw,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": sign(raw)},
        timeout=10,
    )
    print(f"Valid Onboarding Response: HTTP {good_resp.status_code} -> {good_resp.json()}\n")

    print("--- STEP 3: Simulating Overlapping Scanner Alerts & Deterministic Deduplication (Module 3) ---")
    f1 = {
        "asset_uuid": "uuid-win11-014",
        "reported_identifier": "WS-OW-014.corp.local",
        "cve_id": "CVE-2024-38077",
        "cvss_score": 9.8,
        "scanner_name": "ManageEngine-Endpoint-Agent",
    }
    f2 = {
        "asset_uuid": "uuid-win11-014",
        "reported_identifier": "10.20.1.14",
        "cve_id": "CVE-2024-38077",
        "cvss_score": 9.8,
        "scanner_name": "Sophos-Network-Sensor",
    }
    r1 = requests.post(f"{BASE_URL}/api/v1/telemetry/findings", json=f1, timeout=10)
    print("Scanner 1 Ingest:", r1.json())
    r2 = requests.post(f"{BASE_URL}/api/v1/telemetry/findings", json=f2, timeout=10)
    print("Scanner 2 Ingest (Merged):", r2.json())
    print(f"\nRefresh {BASE_URL}/ in your browser to view the deduplicated triage queue!")


if __name__ == "__main__":
    main()
