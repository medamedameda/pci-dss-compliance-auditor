"""
PCI-DSS Compliance Auditor — Data Models
=========================================

Pydantic v2 models for the PCI-DSS network compliance auditing system.

PCI-DSS (Payment Card Industry Data Security Standard) is the global security
standard for organizations that handle credit card data. Visa, Mastercard,
and other card brands REQUIRE compliance. Version 4.0 (current as of 2024)
has 12 top-level requirements covering network security, encryption, access
control, monitoring, and more.

For network engineers, the most relevant requirements are:
  - Req 1: Install and maintain network security controls (firewalls, ACLs)
  - Req 2: Apply secure configurations to all system components
  - Req 4: Protect cardholder data with strong cryptography during transit
  - Req 8: Identify users and authenticate access to system components
  - Req 10: Log and monitor all access to system components and cardholder data
  - Req 11: Test security of systems and networks regularly
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class DeviceType(str, Enum):
    """
    Network device classifications in a data center.

    In a Visa-class payment processing facility, each device type has a
    different security profile and set of applicable PCI-DSS requirements.
    """
    router = "router"       # Layer 3 — routes traffic between subnets/VLANs
    switch = "switch"       # Layer 2 — connects devices within a subnet
    firewall = "firewall"   # Stateful inspection — enforces security policies


class ComplianceStatus(str, Enum):
    """
    Result of a single PCI-DSS compliance check against a device config.

    PCI-DSS assessments are binary at the requirement level (pass/fail),
    but auditors often use a graded scale during gap analysis to prioritize
    remediation efforts.
    """
    compliant = "compliant"     # ✅ Config meets the requirement
    warning = "warning"         # ⚠️ Partially meets or uses weak implementation
    violation = "violation"     # ❌ Config does NOT meet the requirement
    not_applicable = "not_applicable"  # ➖ Rule doesn't apply to this device type


class PCIDSSCategory(str, Enum):
    """
    Top-level PCI-DSS requirement categories relevant to network devices.

    The full PCI-DSS standard has 12 requirements, but network infrastructure
    is primarily evaluated against these 6. A Qualified Security Assessor (QSA)
    audits each one during the annual assessment.
    """
    network_security = "network_security"         # Req 1: Firewalls, ACLs, segmentation
    secure_configuration = "secure_configuration"  # Req 2: Harden defaults, disable unused
    encryption = "encryption"                      # Req 4: Encrypt data in transit
    access_control = "access_control"              # Req 8: Auth, passwords, unique IDs
    logging_monitoring = "logging_monitoring"       # Req 10: Audit trails, syslog
    security_testing = "security_testing"           # Req 11: IDS/IPS, vulnerability scans


# ---------------------------------------------------------------------------
# PCI-DSS Requirement Definition
# ---------------------------------------------------------------------------

class PCIDSSRequirement(BaseModel):
    """
    A specific PCI-DSS sub-requirement that can be checked against a config.

    Example: Requirement 2.2.7 says "All non-console administrative access
    is encrypted using strong cryptography" — meaning SSH only, no Telnet.
    """
    id: str = Field(
        ...,
        description="PCI-DSS requirement ID, e.g. '2.2.7'",
        examples=["1.2.1", "2.2.7", "10.2.1"]
    )
    title: str = Field(
        ...,
        description="Short human-readable title of the requirement"
    )
    description: str = Field(
        ...,
        description="Full description of what the requirement mandates"
    )
    category: PCIDSSCategory = Field(
        ...,
        description="Which PCI-DSS category this belongs to"
    )
    severity_if_failed: ComplianceStatus = Field(
        default=ComplianceStatus.violation,
        description="Default severity when this check fails (violation or warning)"
    )


# ---------------------------------------------------------------------------
# Device Models
# ---------------------------------------------------------------------------

class Device(BaseModel):
    """
    A network device in the data center with its running configuration.

    In PCI-DSS, every 'system component' in or connected to the CDE
    (Cardholder Data Environment) must be audited. The CDE includes
    all devices that process, store, or transmit cardholder data, PLUS
    any device on the same network segment.
    """
    id: str = Field(
        default_factory=lambda: f"dev-{uuid.uuid4().hex[:8]}",
        description="Unique device identifier"
    )
    name: str = Field(..., description="Device hostname, e.g. 'CORE-RTR-01'")
    device_type: DeviceType = Field(..., description="Router, switch, or firewall")
    ip: str = Field(..., description="Management IP address")
    location: str = Field(
        default="DC-East Ashburn, VA",
        description="Physical location — Ashburn is a major DC corridor"
    )
    # The config_text holds the device's running configuration.
    # In production, this would be pulled via SSH using NAPALM or Netmiko.
    # For this portfolio project, we use realistic sample configs.
    config_text: str = Field(
        default="",
        description="Device running configuration (Cisco IOS format)"
    )


class DeviceSummary(BaseModel):
    """
    Lightweight device info for list views (without the full config text).
    Avoids sending potentially large configs when only metadata is needed.
    """
    id: str
    name: str
    device_type: DeviceType
    ip: str
    location: str
    config_lines: int = Field(
        default=0,
        description="Number of lines in the configuration"
    )


class Link(BaseModel):
    """
    A network link between two devices.
    Reuses the same concept from Project 1 (Incident Response).
    """
    source: str = Field(..., description="Source device ID")
    target: str = Field(..., description="Target device ID")
    interface_source: str = Field(
        default="",
        description="Source interface, e.g. 'GigabitEthernet0/0'"
    )
    interface_target: str = Field(
        default="",
        description="Target interface"
    )


# ---------------------------------------------------------------------------
# Compliance Check Results
# ---------------------------------------------------------------------------

class Violation(BaseModel):
    """
    A single PCI-DSS compliance check result for one rule on one device.

    Each violation includes the 'evidence' — the specific config line (or
    absence of a line) that caused the failure. This is how real QSA audits
    work: every finding must be backed by evidence from the actual config.
    """
    id: str = Field(
        default_factory=lambda: f"vio-{uuid.uuid4().hex[:8]}",
        description="Unique violation identifier"
    )
    device_id: str = Field(..., description="Which device this violation is on")
    device_name: str = Field(..., description="Device hostname for display")
    requirement: PCIDSSRequirement = Field(
        ...,
        description="The PCI-DSS requirement that was checked"
    )
    status: ComplianceStatus = Field(
        ...,
        description="Result: compliant, warning, violation, or not_applicable"
    )
    evidence: str = Field(
        default="",
        description="The config line(s) or absence thereof that triggered this finding"
    )
    message: str = Field(
        default="",
        description="Human-readable explanation of what was found"
    )
    # AI analysis is populated later when the user clicks "Analyze with AI"
    ai_explanation: Optional[AIExplanation] = Field(
        default=None,
        description="AI-generated detailed analysis (populated on demand)"
    )


class AIExplanation(BaseModel):
    """
    AI-generated analysis of a PCI-DSS violation.

    What makes this special for the Visa interview: the 'visa_context' field
    explains how each violation specifically impacts a payment processing
    network — not just generic security advice.
    """
    why_it_matters: str = Field(
        ...,
        description="Why this violation is a security risk in plain language"
    )
    visa_context: str = Field(
        ...,
        description="How this impacts a payment network like VisaNet specifically"
    )
    fix_commands: list[str] = Field(
        default_factory=list,
        description="Exact Cisco IOS commands to remediate the violation"
    )
    explanation: str = Field(
        ...,
        description="Technical deep-dive: what the vulnerability is and how it's exploited"
    )


# Update Violation's forward reference now that AIExplanation is defined
Violation.model_rebuild()


# ---------------------------------------------------------------------------
# Compliance Reports
# ---------------------------------------------------------------------------

class DeviceComplianceReport(BaseModel):
    """
    Full compliance assessment for a single device.

    In PCI-DSS, each system component gets its own assessment. The QSA
    reviews the device config, checks it against applicable requirements,
    and produces a report like this.

    Scoring: (passed_checks / total_applicable_checks) * 100
    """
    device_id: str
    device_name: str
    device_type: DeviceType
    device_ip: str
    total_checks: int = Field(..., description="Total PCI-DSS rules checked")
    passed: int = Field(..., description="Rules that passed")
    failed: int = Field(..., description="Rules that failed (violations)")
    warnings: int = Field(..., description="Rules with partial compliance")
    score: float = Field(
        ...,
        ge=0,
        le=100,
        description="Compliance score: 0-100%. Below 70% is critical."
    )
    violations: list[Violation] = Field(
        default_factory=list,
        description="All check results (both passed and failed)"
    )
    scanned_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="When this scan was performed"
    )


class OverallCompliance(BaseModel):
    """
    Aggregate compliance across all devices in the network.

    A PCI-DSS assessment covers the ENTIRE CDE, not just individual devices.
    The overall score represents the organization's compliance posture.
    Visa requires 100% compliance — there's no 'mostly compliant'.
    """
    total_devices: int
    avg_score: float = Field(
        ...,
        description="Average compliance score across all devices"
    )
    critical_violations: int = Field(
        ...,
        description="Number of violations (not warnings) across all devices"
    )
    warning_count: int = Field(
        ...,
        description="Number of warnings across all devices"
    )
    passed_count: int = Field(
        ...,
        description="Number of passed checks across all devices"
    )
    devices_at_risk: int = Field(
        ...,
        description="Devices scoring below 70% — need immediate attention"
    )
    reports: list[DeviceComplianceReport] = Field(
        default_factory=list,
        description="Per-device compliance reports"
    )


# ---------------------------------------------------------------------------
# API Request/Response Models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    """Request to run a compliance scan."""
    device_ids: list[str] = Field(
        default_factory=list,
        description="Specific devices to scan. Empty = scan all devices."
    )


class ComplianceSummary(BaseModel):
    """
    Lightweight dashboard stats — avoids sending full violation details
    when only summary numbers are needed.
    """
    total_devices: int
    avg_score: float
    critical_violations: int
    warning_count: int
    passed_count: int
    devices_at_risk: int
    device_scores: list[DeviceScoreEntry] = Field(
        default_factory=list,
        description="Quick reference: device name + score"
    )


class DeviceScoreEntry(BaseModel):
    """A single device's name and compliance score for the summary view."""
    device_id: str
    device_name: str
    device_type: DeviceType
    score: float
    violation_count: int
    warning_count: int


# Fix forward reference
ComplianceSummary.model_rebuild()


class Topology(BaseModel):
    """Network topology for visualization."""
    devices: list[DeviceSummary] = Field(default_factory=list)
    links: list[Link] = Field(default_factory=list)
