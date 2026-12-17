import hashlib
import hmac
import json
import pytest
from fastapi.testclient import TestClient
import src.main as main_module


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_triage.db"
    monkeypatch.setattr(main_module, "DB_PATH", str(db_file))
    monkeypatch.setattr(main_module, "HMAC_SECRET", b"test-secret-key")
    main_module.init_db()
    return TestClient(main_module.app)


def _sign(body_bytes: bytes, secret: bytes = b"test-secret-key") -> str:
    return "sha256=" + hmac.new(secret, body_bytes, hashlib.sha256).hexdigest()


def test_verify_hmac_valid_signature():
    body = b'{"hello":"world"}'
    sig = _sign(body)
    main_module.verify_hmac(body, sig)


def test_verify_hmac_missing_or_tampered_rejected():
    body = b'{"hello":"world"}'
    with pytest.raises(Exception) as exc_missing:
        main_module.verify_hmac(body, None)
    assert getattr(exc_missing.value, "status_code", None) == 401

    with pytest.raises(Exception) as exc_bad:
        main_module.verify_hmac(body, "sha256=deadbeef")
    assert getattr(exc_bad.value, "status_code", None) == 401


def test_select_scan_profile_routing():
    assert main_module.select_scan_profile("workstation") == "LIGHTWEIGHT_BASELINE_CPU_CAP_8PCT"
    assert main_module.select_scan_profile("on_prem_server") == "HYBRID_SERVER_PATCH_AND_PORT_CHECK"
    assert main_module.select_scan_profile("cloud_vpc") == "CLOUD_VPC_POSTURE_AND_EXPOSURE_SCAN"


def test_onboarding_webhook_rejects_invalid_env(client):
    payload = {
        "timestamp": "2026-12-10T00:00:00Z",
        "asset_uuid": "uuid-test-001",
        "hostname": "BAD-ENV-HOST",
        "environment": "unsupported_env",
        "source": "mdm_enrollment",
        "criticality_weight": 1.0,
    }
    raw = json.dumps(payload).encode("utf-8")
    resp = client.post(
        "/api/v1/webhooks/onboarding",
        data=raw,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": _sign(raw)},
    )
    assert resp.status_code == 422


def test_deduplication_merges_overlapping_scanners(client):
    payload = {
        "timestamp": "2026-12-10T00:00:00Z",
        "asset_uuid": "uuid-srv-009",
        "hostname": "SRV-APP-09",
        "ip_address": "10.10.9.9",
        "environment": "on_prem_server",
        "source": "entra_id",
        "criticality_weight": 1.5,
    }
    raw = json.dumps(payload).encode("utf-8")
    onboard_resp = client.post(
        "/api/v1/webhooks/onboarding",
        data=raw,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": _sign(raw)},
    )
    assert onboard_resp.status_code == 202

    f1 = {
        "asset_uuid": "uuid-srv-009",
        "reported_identifier": "SRV-APP-09.local",
        "cve_id": "CVE-2024-12345",
        "cvss_score": 8.0,
        "scanner_name": "Scanner-B",
    }
    f2 = {
        "asset_uuid": "uuid-srv-009",
        "reported_identifier": "10.10.9.9",
        "cve_id": "CVE-2024-12345",
        "cvss_score": 8.0,
        "scanner_name": "Scanner-A",
    }
    r1 = client.post("/api/v1/telemetry/findings", json=f1)
    r2 = client.post("/api/v1/telemetry/findings", json=f2)
    assert r1.status_code == 201
    assert r2.status_code == 201
    data = r2.json()
    assert data["raw_alerts_collapsed"] == 2
    assert data["merged_scanners"] == ["Scanner-A", "Scanner-B"]
    assert data["composite_score"] == 12.0


def test_composite_score_defaults_weight_when_unregistered(client):
    finding = {
        "asset_uuid": "uuid-unregistered-77",
        "reported_identifier": "10.50.0.77",
        "cve_id": "CVE-2025-0001",
        "cvss_score": 7.5,
        "scanner_name": "Network-Sensor",
    }
    resp = client.post("/api/v1/telemetry/findings", json=finding)
    assert resp.status_code == 201
    assert resp.json()["composite_score"] == 7.5
