"""
PCI-DSS Compliance Auditor — FastAPI Application
==================================================

REST API for scanning network device configurations against PCI-DSS
requirements and generating AI-powered remediation guidance.

Runs on port 8001 (alongside Project 1 on port 8000).

Endpoints:
  GET  /api/topology               Network devices and links
  GET  /api/devices                All devices (summary, no full config)
  GET  /api/devices/{id}           Full device detail with config text
  GET  /api/devices/{id}/config    Raw config text only
  POST /api/scan                   Run compliance scan
  GET  /api/compliance             Latest overall compliance report
  GET  /api/compliance/{id}        Device-specific compliance report
  POST /api/violations/{id}/analyze  AI analysis for a violation
  GET  /api/requirements           All PCI-DSS requirements checked
  GET  /api/summary                Dashboard stats
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from models.schemas import (
    ComplianceSummary,
    DeviceComplianceReport,
    DeviceScoreEntry,
    DeviceSummary,
    OverallCompliance,
    ScanRequest,
    Topology,
)
from data.topology import DEVICES, DEVICE_MAP, LINKS, get_device_summaries
from data.configs import load_configs
from engine.scanner import REQUIREMENTS, scan_all_devices, scan_device
from engine.analyzer import analyze_violation

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# In-Memory State
# ---------------------------------------------------------------------------
# Same pattern as Project 1: no database for portfolio simplicity.
# State resets on restart — this is intentional for a demo project.

compliance_store: Optional[OverallCompliance] = None
ai_analyses_store: dict[str, dict] = {}  # violation_id -> analysis


# ---------------------------------------------------------------------------
# Application Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load configs and log startup info."""
    load_configs()
    loaded = sum(1 for d in DEVICES if d.config_text)
    logger.info(f"PCI-DSS Compliance Auditor starting...")
    logger.info(f"Loaded {loaded} device configs, {len(LINKS)} links, {len(REQUIREMENTS)} rules")
    yield
    logger.info("Shutting down...")


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="PCI-DSS Compliance Auditor",
    description="AI-powered network configuration compliance scanning against PCI-DSS v4.0",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow frontend dev servers
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5174", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Topology Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/topology", response_model=Topology)
async def get_topology():
    """Return network topology (devices + links) for visualization."""
    return Topology(
        devices=get_device_summaries(),
        links=LINKS,
    )


# ---------------------------------------------------------------------------
# Device Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/devices", response_model=list[DeviceSummary])
async def list_devices():
    """List all devices with summary info (no full config text)."""
    return get_device_summaries()


@app.get("/api/devices/{device_id}")
async def get_device(device_id: str):
    """Get full device detail including configuration text."""
    device = DEVICE_MAP.get(device_id)
    if not device:
        raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found")
    return device.model_dump()


@app.get("/api/devices/{device_id}/config")
async def get_device_config(device_id: str):
    """Get raw configuration text for a device."""
    device = DEVICE_MAP.get(device_id)
    if not device:
        raise HTTPException(status_code=404, detail=f"Device '{device_id}' not found")
    return {"device_id": device_id, "config": device.config_text}


# ---------------------------------------------------------------------------
# Compliance Scan Endpoints
# ---------------------------------------------------------------------------

@app.post("/api/scan", response_model=OverallCompliance)
async def run_scan(request: ScanRequest = ScanRequest()):
    """
    Run PCI-DSS compliance scan across all (or specified) devices.

    This is the core action — it runs all 15 rules against each device
    config and calculates compliance scores.
    """
    global compliance_store

    device_ids = request.device_ids if request.device_ids else None
    compliance_store = scan_all_devices(device_ids)

    logger.info(
        f"Scan complete: {compliance_store.total_devices} devices, "
        f"avg score {compliance_store.avg_score}%, "
        f"{compliance_store.critical_violations} violations, "
        f"{compliance_store.devices_at_risk} at risk"
    )

    return compliance_store


@app.get("/api/compliance")
async def get_compliance():
    """Get the latest overall compliance report."""
    if not compliance_store:
        raise HTTPException(
            status_code=404,
            detail="No scan has been run yet. POST /api/scan first."
        )
    return compliance_store


@app.get("/api/compliance/{device_id}", response_model=DeviceComplianceReport)
async def get_device_compliance(device_id: str):
    """Get compliance report for a specific device."""
    if not compliance_store:
        raise HTTPException(
            status_code=404,
            detail="No scan has been run yet. POST /api/scan first."
        )
    for report in compliance_store.reports:
        if report.device_id == device_id:
            return report
    raise HTTPException(status_code=404, detail=f"No report for device '{device_id}'")


# ---------------------------------------------------------------------------
# AI Analysis Endpoints
# ---------------------------------------------------------------------------

@app.post("/api/violations/{violation_id}/analyze")
async def analyze_violation_endpoint(violation_id: str):
    """
    Get AI-powered analysis for a specific violation.

    Returns explanation of WHY it matters, Visa-specific context,
    exact fix commands, and technical deep-dive.
    """
    if not compliance_store:
        raise HTTPException(
            status_code=404,
            detail="No scan has been run yet. POST /api/scan first."
        )

    # Find the violation across all reports
    for report in compliance_store.reports:
        for violation in report.violations:
            if violation.id == violation_id:
                analysis = await analyze_violation(violation)
                # Store analysis on the violation object
                violation.ai_explanation = analysis
                return analysis.model_dump()

    raise HTTPException(status_code=404, detail=f"Violation '{violation_id}' not found")


# ---------------------------------------------------------------------------
# Reference Data Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/requirements")
async def list_requirements():
    """List all PCI-DSS requirements that are checked by the scanner."""
    return [
        {
            "rule_key": key,
            "id": req.id,
            "title": req.title,
            "description": req.description,
            "category": req.category.value,
        }
        for key, req in REQUIREMENTS.items()
    ]


@app.get("/api/summary", response_model=ComplianceSummary)
async def get_summary():
    """Get lightweight dashboard stats."""
    if not compliance_store:
        # Return zeros if no scan has been run
        return ComplianceSummary(
            total_devices=len(DEVICES),
            avg_score=0,
            critical_violations=0,
            warning_count=0,
            passed_count=0,
            devices_at_risk=0,
            device_scores=[],
        )

    device_scores = [
        DeviceScoreEntry(
            device_id=r.device_id,
            device_name=r.device_name,
            device_type=r.device_type,
            score=r.score,
            violation_count=r.failed,
            warning_count=r.warnings,
        )
        for r in compliance_store.reports
    ]

    return ComplianceSummary(
        total_devices=compliance_store.total_devices,
        avg_score=compliance_store.avg_score,
        critical_violations=compliance_store.critical_violations,
        warning_count=compliance_store.warning_count,
        passed_count=compliance_store.passed_count,
        devices_at_risk=compliance_store.devices_at_risk,
        device_scores=device_scores,
    )
