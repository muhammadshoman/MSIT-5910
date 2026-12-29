"""PyTest suite verifying TC-01 through TC-06 for MSIT-5910 (v0.4.0-release)."""
import hashlib
import hmac
import json
import os

import pytest
from fastapi.testclient import TestClient
from src import main

SECRET = os.getenv("WEBHOOK_HMAC_SECRET", "dev-secret-key").encode("utf-8")


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    db_file = str(tmp_path / "test_orchestrator.db")
    monkeypatch.setattr(main, "DB_PATH", db_file)
    main.init_db()
    yield


def sign(body: bytes) -> str:
    return hmac.new(SECRET, body, hashlib.sha256).hexdigest()


def test_tc01_invalid_hmac_rejected():
    client = TestClient(main.app)
    body = json.dumps({"asset_uuid": "bad-01", "hostname": "BAD", "asset_type": "workstation"}).encode("utf-8")
    resp = client.post("/webhooks/onboarding", content=body, headers={"x-hub-signature": "tampered"})
    assert resp.status_code == 401


def test_tc02_tc03_valid_onboarding_and_profile():
    client = TestClient(main.app)
    body = json.dumps({"asset_uuid": "ws-101", "hostname": "OW-LP-101", "asset_type": "workstation", "criticality_weight": 1.3}).encode("utf-8")
    resp = client.post("/webhooks/onboarding", content=body, headers={"x-hub-signature": sign(body)})
    assert resp.status_code == 202
    assert resp.json()["scan_profile"] == "LIGHTWEIGHT_BASELINE_CPU_CAP_8PCT"


def test_tc04_tc05_deduplication_and_sorted_scanners():
    client = TestClient(main.app)
    body = json.dumps({"asset_uuid": "ws-101", "hostname": "OW-LP-101", "asset_type": "workstation", "criticality_weight": 1.3}).encode("utf-8")
    client.post("/webhooks/onboarding", content=body, headers={"x-hub-signature": sign(body)})

    client.post("/findings", json={"asset_uuid": "ws-101", "cve_id": "CVE-2026-1042", "cvss_score": 9.8, "scanner": "Sophos"})
    client.post("/findings", json={"asset_uuid": "ws-101", "cve_id": "CVE-2026-1042", "cvss_score": 9.8, "scanner": "ManageEngine"})
    client.post("/findings", json={"asset_uuid": "ws-101", "cve_id": "CVE-2026-1042", "cvss_score": 9.8, "scanner": "Sophos"})

    triage = client.get("/triage").json()
    assert len(triage) == 1
    assert triage[0]["composite_score"] == 12.74
    assert triage[0]["scanners"] == ["ManageEngine", "Sophos"]


def test_tc06_out_of_order_finding_fallback_weight():
    client = TestClient(main.app)
    resp = client.post("/findings", json={"asset_uuid": "unregistered-01", "cve_id": "CVE-2026-9999", "cvss_score": 7.5, "scanner": "Sophos"})
    assert resp.status_code == 202
    assert resp.json()["composite_score"] == 7.5
