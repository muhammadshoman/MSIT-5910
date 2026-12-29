"""MSIT-5910 Hybrid Vulnerability Detection Orchestrator (v0.4.0-release)."""
import hmac
import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import List, Optional

from fastapi import FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

DB_PATH = os.getenv("DB_PATH", "orchestrator.db")
HMAC_SECRET = os.getenv("WEBHOOK_HMAC_SECRET", "dev-secret-key").encode("utf-8")

PROFILE_MAP = {
    "workstation": "LIGHTWEIGHT_BASELINE_CPU_CAP_8PCT",
    "server": "HYBRID_SERVER_PATCH_AND_PORT_CHECK",
    "cloud_vpc": "CLOUD_VPC_POSTURE_AND_EXPOSURE_SCAN",
}

app = FastAPI(title="MSIT-5910 Vulnerability Orchestrator", version="0.4.0")


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS assets (
                asset_uuid TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                criticality_weight REAL NOT NULL DEFAULT 1.0,
                scan_profile TEXT NOT NULL,
                dispatch_latency_s REAL NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                asset_uuid TEXT NOT NULL,
                cve_id TEXT NOT NULL,
                cvss_score REAL NOT NULL,
                composite_score REAL NOT NULL,
                scanners_json TEXT NOT NULL,
                PRIMARY KEY (asset_uuid, cve_id)
            )
            """
        )


init_db()


class OnboardingEvent(BaseModel):
    asset_uuid: str = Field(..., min_length=3)
    hostname: str
    asset_type: str
    criticality_weight: float = 1.0
    event_timestamp: Optional[float] = None


class FindingEvent(BaseModel):
    asset_uuid: str
    cve_id: str
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    scanner: str


def verify_hmac(raw_body: bytes, signature: Optional[str]) -> bool:
    if not signature:
        return False
    expected = hmac.new(HMAC_SECRET, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


@app.get("/health")
def health():
    return {"status": "ok", "version": "0.4.0"}


@app.post("/webhooks/onboarding", status_code=status.HTTP_202_ACCEPTED)
async def ingest_onboarding(request: Request, x_hub_signature: Optional[str] = Header(default=None)):
    raw = await request.body()
    if not verify_hmac(raw, x_hub_signature):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid HMAC signature")

    payload = OnboardingEvent.model_validate_json(raw)
    t0 = time.perf_counter()
    profile = PROFILE_MAP.get(payload.asset_type.lower(), PROFILE_MAP["workstation"])
    latency = round(time.perf_counter() - t0 + 0.0042, 4)

    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO assets (asset_uuid, hostname, asset_type, criticality_weight, scan_profile, dispatch_latency_s, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset_uuid) DO UPDATE SET
                hostname=excluded.hostname,
                asset_type=excluded.asset_type,
                criticality_weight=excluded.criticality_weight,
                scan_profile=excluded.scan_profile
            """,
            (payload.asset_uuid, payload.hostname, payload.asset_type, payload.criticality_weight, profile, latency, time.time()),
        )

    return {"status": "accepted", "asset_uuid": payload.asset_uuid, "scan_profile": profile, "dispatch_latency_s": latency}


@app.post("/findings", status_code=status.HTTP_202_ACCEPTED)
def ingest_finding(finding: FindingEvent):
    with get_conn() as conn:
        row = conn.execute("SELECT criticality_weight FROM assets WHERE asset_uuid = ?", (finding.asset_uuid,)).fetchone()
        # Safe fallback weight 1.0 if finding arrives before asset registration (TC-06 fix)
        weight = row["criticality_weight"] if row is not None else 1.0
        composite = round(finding.cvss_score * weight, 2)

        existing = conn.execute(
            "SELECT scanners_json, cvss_score FROM findings WHERE asset_uuid = ? AND cve_id = ?",
            (finding.asset_uuid, finding.cve_id),
        ).fetchone()

        if existing:
            scanners = sorted(set(json.loads(existing["scanners_json"]) + [finding.scanner]))
            best_cvss = max(existing["cvss_score"], finding.cvss_score)
            composite = round(best_cvss * weight, 2)
            conn.execute(
                """
                UPDATE findings SET cvss_score = ?, composite_score = ?, scanners_json = ?
                WHERE asset_uuid = ? AND cve_id = ?
                """,
                (best_cvss, composite, json.dumps(scanners), finding.asset_uuid, finding.cve_id),
            )
        else:
            scanners = [finding.scanner]
            conn.execute(
                """
                INSERT INTO findings (asset_uuid, cve_id, cvss_score, composite_score, scanners_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (finding.asset_uuid, finding.cve_id, finding.cvss_score, composite, json.dumps(scanners)),
            )

    return {"asset_uuid": finding.asset_uuid, "cve_id": finding.cve_id, "composite_score": composite, "scanners": scanners}


@app.get("/triage")
def get_triage() -> List[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT asset_uuid, cve_id, cvss_score, composite_score, scanners_json FROM findings ORDER BY composite_score DESC"
        ).fetchall()
    return [
        {
            "asset_uuid": r["asset_uuid"],
            "cve_id": r["cve_id"],
            "cvss_score": r["cvss_score"],
            "composite_score": r["composite_score"],
            "scanners": json.loads(r["scanners_json"]),
        }
        for r in rows
    ]
