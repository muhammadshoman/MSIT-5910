import hashlib
import hmac
import json
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

DB_PATH = os.getenv("DATABASE_PATH", "triage_demo.db")
HMAC_SECRET = os.getenv("WEBHOOK_HMAC_SECRET", "demo-secret-key-change-me").encode("utf-8")

app = FastAPI(title="Hybrid Vulnerability Orchestrator", version="0.4.0")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS assets (
            asset_uuid TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            ip_address TEXT,
            environment TEXT NOT NULL,
            criticality_weight REAL NOT NULL DEFAULT 1.0,
            onboarded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_jobs (
            job_id TEXT PRIMARY KEY,
            correlation_id TEXT NOT NULL,
            asset_uuid TEXT NOT NULL,
            scan_profile TEXT NOT NULL,
            status TEXT NOT NULL,
            dispatched_at TEXT NOT NULL,
            latency_seconds REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            dedup_key TEXT PRIMARY KEY,
            asset_uuid TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            cvss_score REAL NOT NULL,
            composite_score REAL NOT NULL,
            scanners TEXT NOT NULL,
            raw_alert_count INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'OPEN'
        );
        """
    )
    conn.commit()
    conn.close()


init_db()


class OnboardingWebhook(BaseModel):
    timestamp: str
    asset_uuid: str
    hostname: str
    ip_address: str = "10.10.24.14"
    environment: str = Field(pattern="^(workstation|on_prem_server|cloud_vpc)$")
    source: str = Field(pattern="^(entra_id|mdm_enrollment)$")
    criticality_weight: float = 1.2


class ScannerFinding(BaseModel):
    asset_uuid: str
    reported_identifier: str
    cve_id: str
    cvss_score: float
    scanner_name: str


def verify_hmac(raw_body: bytes, signature_header: str | None):
    if not signature_header:
        raise HTTPException(status_code=401, detail="Missing X-Hub-Signature-256 header")
    expected = "sha256=" + hmac.new(HMAC_SECRET, raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header):
        raise HTTPException(status_code=401, detail="Invalid HMAC signature")


def select_scan_profile(environment: str) -> str:
    profiles = {
        "workstation": "LIGHTWEIGHT_BASELINE_CPU_CAP_8PCT",
        "on_prem_server": "HYBRID_SERVER_PATCH_AND_PORT_CHECK",
        "cloud_vpc": "CLOUD_VPC_POSTURE_AND_EXPOSURE_SCAN",
    }
    return profiles[environment]


@app.post("/api/v1/webhooks/onboarding", status_code=202)
async def ingest_onboarding_event(
    request: Request,
    payload: OnboardingWebhook,
    x_hub_signature_256: str | None = Header(default=None),
):
    t0 = time.perf_counter()
    raw_body = await request.body()
    verify_hmac(raw_body, x_hub_signature_256)

    correlation_id = f"corr-{uuid.uuid4().hex[:10]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    profile = select_scan_profile(payload.environment)
    job_id = f"job-{uuid.uuid4().hex[:8]}"
    latency = round(time.perf_counter() - t0, 4)

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO assets (asset_uuid, hostname, ip_address, environment, criticality_weight, onboarded_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(asset_uuid) DO UPDATE SET
            hostname=excluded.hostname,
            ip_address=excluded.ip_address,
            environment=excluded.environment,
            criticality_weight=excluded.criticality_weight
        """,
        (
            payload.asset_uuid,
            payload.hostname,
            payload.ip_address,
            payload.environment,
            payload.criticality_weight,
            now_iso,
        ),
    )
    cur.execute(
        """
        INSERT INTO scan_jobs (job_id, correlation_id, asset_uuid, scan_profile, status, dispatched_at, latency_seconds)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (job_id, correlation_id, payload.asset_uuid, profile, "DISPATCHED", now_iso, latency),
    )
    conn.commit()
    conn.close()

    return {
        "status": "accepted",
        "correlation_id": correlation_id,
        "job_id": job_id,
        "scan_profile": profile,
        "dispatch_latency_seconds": latency,
    }


@app.post("/api/v1/telemetry/findings", status_code=201)
def ingest_scanner_finding(finding: ScannerFinding):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT criticality_weight FROM assets WHERE asset_uuid = ?", (finding.asset_uuid,))
    row = cur.fetchone()
    weight = row["criticality_weight"] if row else 1.0

    dedup_key = f"{finding.asset_uuid}:{finding.cve_id}"
    cur.execute("SELECT scanners, raw_alert_count FROM vulnerabilities WHERE dedup_key = ?", (dedup_key,))
    existing = cur.fetchone()

    if existing:
        scanners = sorted(set(json.loads(existing["scanners"]) + [finding.scanner_name]))
        raw_count = existing["raw_alert_count"] + 1
    else:
        scanners = sorted({finding.scanner_name})
        raw_count = 1

    composite_score = round(finding.cvss_score * weight, 2)
    cur.execute(
        """
        INSERT INTO vulnerabilities (dedup_key, asset_uuid, cve_id, cvss_score, composite_score, scanners, raw_alert_count, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN')
        ON CONFLICT(dedup_key) DO UPDATE SET
            cvss_score=excluded.cvss_score,
            scanners=excluded.scanners,
            raw_alert_count=excluded.raw_alert_count,
            composite_score=excluded.composite_score
        """,
        (
            dedup_key,
            finding.asset_uuid,
            finding.cve_id,
            finding.cvss_score,
            composite_score,
            json.dumps(scanners),
            raw_count,
        ),
    )
    conn.commit()
    conn.close()
    return {
        "dedup_key": dedup_key,
        "merged_scanners": scanners,
        "raw_alerts_collapsed": raw_count,
        "composite_score": composite_score,
    }


@app.get("/", response_class=HTMLResponse)
def triage_dashboard():
    conn = get_db()
    cur = conn.cursor()
    assets = cur.execute("SELECT * FROM assets ORDER BY onboarded_at DESC").fetchall()
    jobs = cur.execute("SELECT * FROM scan_jobs ORDER BY dispatched_at DESC").fetchall()
    vulns = cur.execute(
        """
        SELECT v.*, a.hostname, a.environment
        FROM vulnerabilities v
        LEFT JOIN assets a ON v.asset_uuid = a.asset_uuid
        ORDER BY v.composite_score DESC
        """
    ).fetchall()
    conn.close()

    total_raw = sum(v["raw_alert_count"] for v in vulns)
    dedup_count = len(vulns)
    reduction = round(((total_raw - dedup_count) / total_raw) * 100, 1) if total_raw else 0.0

    vuln_rows = "".join(
        f"<tr><td>{v['hostname'] or 'Unmatched Host'} ({v['asset_uuid']})</td><td>{v['environment'] or 'unassigned'}</td>"
        f"<td><strong>{v['cve_id']}</strong></td><td>{v['cvss_score']}</td>"
        f"<td><strong>{v['composite_score']}</strong></td><td>{', '.join(json.loads(v['scanners']))}</td>"
        f"<td>{v['raw_alert_count']} -> 1</td></tr>"
        for v in vulns
    ) or "<tr><td colspan='7'>No findings ingested yet. Run demo_runner.py to simulate onboarding & scans.</td></tr>"

    job_rows = "".join(
        f"<tr><td>{j['job_id']}</td><td>{j['asset_uuid']}</td><td>{j['scan_profile']}</td>"
        f"<td>{j['status']}</td><td>{j['latency_seconds']}s</td></tr>"
        for j in jobs
    ) or "<tr><td colspan='5'>No scan jobs dispatched yet.</td></tr>"

    return f"""
    <html>
    <head><title>Hybrid Vulnerability Triage Dashboard</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
        h1, h2 {{ color: #1e3a8a; }}
        .cards {{ display: flex; gap: 16px; margin-bottom: 20px; }}
        .card {{ background: white; padding: 14px 20px; border-radius: 8px; border: 1px solid #cbd5e1; }}
        table {{ width: 100%; border-collapse: collapse; background: white; margin-bottom: 24px; }}
        th, td {{ border: 1px solid #cbd5e1; padding: 10px; text-align: left; }}
        th {{ background: #1e3a8a; color: white; }}
    </style></head>
    <body>
        <h1>Hybrid Vulnerability Triage Dashboard</h1>
        <div class="cards">
            <div class="card"><strong>Onboarded Assets:</strong> {len(assets)}</div>
            <div class="card"><strong>Raw Alerts Ingested:</strong> {total_raw}</div>
            <div class="card"><strong>Deduplicated CVEs:</strong> {dedup_count}</div>
            <div class="card"><strong>Noise Reduction:</strong> {reduction}%</div>
        </div>
        <h2>Prioritized Vulnerability Queue (Deterministic UUID Correlation)</h2>
        <table>
            <tr><th>Asset (UUID)</th><th>Environment</th><th>CVE</th><th>CVSS</th><th>Composite Score</th><th>Sources</th><th>Dedup</th></tr>
            {vuln_rows}
        </table>
        <h2>Automated Onboarding Scan Dispatch Log (Target SLA: &lt;= 900s)</h2>
        <table>
            <tr><th>Job ID</th><th>Asset UUID</th><th>Scoped Profile</th><th>Status</th><th>Dispatch Latency</th></tr>
            {job_rows}
        </table>
    </body>
    </html>
    """
