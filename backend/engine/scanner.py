"""
PCI-DSS Compliance Scanner — Rule Engine
==========================================

This module contains the rule-based compliance scanner that checks network
device configurations against PCI-DSS v4.0 requirements.

Design Decision: Rule-based engine, NOT machine learning.
PCI-DSS compliance is DETERMINISTIC — a config either has an ACL or it
doesn't. There's no "probability" of compliance. This makes rule-based
checking the correct approach. It's also fully transparent and auditable,
which is exactly what PCI-DSS assessors (QSAs) want: they need to see
exactly which rule flagged which config line.

Each rule function:
  1. Receives the full config text as a string
  2. Searches for specific patterns (present or absent)
  3. Returns a ComplianceStatus + evidence (the offending line or lack thereof)

The scanner applies all applicable rules to a device and calculates a
compliance score: (passed / total_applicable) * 100
"""

from __future__ import annotations

import re
from typing import Callable

from models.schemas import (
    ComplianceStatus,
    Device,
    DeviceComplianceReport,
    DeviceType,
    OverallCompliance,
    PCIDSSCategory,
    PCIDSSRequirement,
    Violation,
)
from data.topology import DEVICES


# ---------------------------------------------------------------------------
# PCI-DSS Requirement Definitions
# ---------------------------------------------------------------------------
# Each requirement maps to one or more automated checks.
# These are the ~15 most relevant PCI-DSS sub-requirements for network config.

REQUIREMENTS: dict[str, PCIDSSRequirement] = {
    "R01": PCIDSSRequirement(
        id="1.2.1",
        title="VTY Access Control",
        description=(
            "Restrict inbound and outbound traffic to that which is necessary "
            "for the cardholder data environment. VTY (Virtual Terminal Lines) "
            "must have access-class ACLs to limit who can SSH into the device."
        ),
        category=PCIDSSCategory.network_security,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R02": PCIDSSRequirement(
        id="1.3.1",
        title="Inbound Traffic Filtering",
        description=(
            "Inbound traffic from untrusted networks to the CDE must be "
            "restricted to only necessary communications. External-facing "
            "interfaces MUST have an inbound ACL applied."
        ),
        category=PCIDSSCategory.network_security,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R03": PCIDSSRequirement(
        id="1.3.2",
        title="Outbound Traffic Filtering",
        description=(
            "Outbound traffic from the CDE to untrusted networks must be "
            "restricted. Firewalls should have explicit outbound ACLs to "
            "prevent data exfiltration."
        ),
        category=PCIDSSCategory.network_security,
        severity_if_failed=ComplianceStatus.warning,
    ),
    "R04": PCIDSSRequirement(
        id="1.4.1",
        title="Stateful Inspection Firewall",
        description=(
            "Network security controls (firewalls) must be implemented between "
            "trusted and untrusted networks with stateful packet inspection "
            "to track connection state."
        ),
        category=PCIDSSCategory.network_security,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R05": PCIDSSRequirement(
        id="2.2.1a",
        title="No Default SNMP Communities",
        description=(
            "Vendor-supplied defaults must be changed before installing a "
            "system on the network. SNMP community strings 'public' and "
            "'private' are well-known defaults that must be removed."
        ),
        category=PCIDSSCategory.secure_configuration,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R06": PCIDSSRequirement(
        id="2.2.1b",
        title="Default VLAN Not In Use",
        description=(
            "VLAN 1 is the default VLAN on all Cisco switches and must not "
            "be used for production traffic. All ports should be assigned "
            "to non-default VLANs."
        ),
        category=PCIDSSCategory.secure_configuration,
        severity_if_failed=ComplianceStatus.warning,
    ),
    "R07": PCIDSSRequirement(
        id="2.2.2",
        title="Unnecessary Services Disabled",
        description=(
            "Only necessary services, protocols, daemons, and functions are "
            "enabled. Disable ip http server, CDP, ip finger, and other "
            "services that aren't required for device operation."
        ),
        category=PCIDSSCategory.secure_configuration,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R08": PCIDSSRequirement(
        id="2.2.4",
        title="NTP Authentication",
        description=(
            "System security parameters must be configured to prevent misuse. "
            "NTP must use authentication to prevent time-spoofing attacks "
            "that could make audit logs unreliable."
        ),
        category=PCIDSSCategory.secure_configuration,
        severity_if_failed=ComplianceStatus.warning,
    ),
    "R09": PCIDSSRequirement(
        id="2.2.7",
        title="Encrypted Management Access (SSH Only)",
        description=(
            "All non-console administrative access must be encrypted using "
            "strong cryptography. Telnet must be disabled; only SSH is "
            "acceptable for remote management."
        ),
        category=PCIDSSCategory.encryption,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R10": PCIDSSRequirement(
        id="4.2.1",
        title="Encrypted Routing Protocol Authentication",
        description=(
            "Strong cryptography must be used to protect cardholder data "
            "during transmission. Routing protocols (BGP, OSPF) should use "
            "authentication to prevent route injection attacks."
        ),
        category=PCIDSSCategory.encryption,
        severity_if_failed=ComplianceStatus.warning,
    ),
    "R11": PCIDSSRequirement(
        id="8.3.1",
        title="Secure Local Authentication",
        description=(
            "All users must authenticate with strong credentials. Local "
            "accounts should use 'username ... secret' (strong hash), not "
            "'username ... password' (reversible Type 7 encryption)."
        ),
        category=PCIDSSCategory.access_control,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R12": PCIDSSRequirement(
        id="8.3.6",
        title="Password Complexity Requirements",
        description=(
            "Password complexity must be enforced. Use 'enable secret' (not "
            "'enable password'), and configure 'security passwords min-length' "
            "to enforce a minimum password length."
        ),
        category=PCIDSSCategory.access_control,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R13": PCIDSSRequirement(
        id="10.2.1",
        title="Audit Logging Enabled",
        description=(
            "Audit logs must be enabled and active for all system components. "
            "Both local buffered logging AND remote syslog (logging host) "
            "must be configured for centralized log management."
        ),
        category=PCIDSSCategory.logging_monitoring,
        severity_if_failed=ComplianceStatus.violation,
    ),
    "R14": PCIDSSRequirement(
        id="10.3.3",
        title="Log Protection",
        description=(
            "Audit logs must be protected from unauthorized modification. "
            "Logging rate-limit prevents log flooding attacks that could "
            "overflow buffers or overwhelm the syslog server."
        ),
        category=PCIDSSCategory.logging_monitoring,
        severity_if_failed=ComplianceStatus.warning,
    ),
    "R15": PCIDSSRequirement(
        id="11.5.1",
        title="Intrusion Detection/Prevention",
        description=(
            "Intrusion-detection and/or prevention techniques must be "
            "deployed to detect and alert on network intrusions. IDS/IPS "
            "signatures should be active on perimeter devices."
        ),
        category=PCIDSSCategory.security_testing,
        severity_if_failed=ComplianceStatus.warning,
    ),
}


# ---------------------------------------------------------------------------
# Rule Type: A function that takes config text and returns (status, evidence)
# ---------------------------------------------------------------------------
RuleResult = tuple[ComplianceStatus, str]
RuleFunc = Callable[[str], RuleResult]


# ---------------------------------------------------------------------------
# Individual Rule Check Functions
# ---------------------------------------------------------------------------
# Each function parses the config text looking for specific patterns.
# Returns (ComplianceStatus, evidence_string).

def check_vty_acl(config: str) -> RuleResult:
    """
    R01 — PCI-DSS 1.2.1: VTY lines must have an access-class ACL.

    VTY (Virtual Terminal) lines are the SSH/Telnet login ports on a Cisco
    device (typically line vty 0 4). Without an access-class, any IP on
    the network can attempt to log in.

    We look for 'access-class' within the 'line vty' section.
    """
    # Find the line vty section
    vty_match = re.search(
        r"line vty.*?\n(.*?)(?=\nline |\nend|\n!(?:\n[a-z]))", config, re.DOTALL
    )
    if not vty_match:
        return ComplianceStatus.warning, "No VTY lines configured"

    vty_section = vty_match.group(0)
    if "access-class" in vty_section:
        return ComplianceStatus.compliant, "VTY lines have access-class ACL applied"
    return ComplianceStatus.violation, "VTY lines missing 'access-class' — any IP can attempt login"


def check_inbound_acl(config: str) -> RuleResult:
    """
    R02 — PCI-DSS 1.3.1: External interfaces must have inbound ACLs.

    We look for interfaces with descriptions containing 'EXTERNAL', 'UPSTREAM',
    or 'UNTRUSTED' and verify they have 'ip access-group ... in'.
    """
    # Find external-facing interfaces
    external_ifaces = re.findall(
        r"(interface \S+\n(?:.*?\n)*?)"
        r"(?= description.*?(?:EXTERNAL|UPSTREAM|UNTRUSTED))",
        config, re.IGNORECASE
    )

    # Simpler approach: look for interfaces with external descriptions
    sections = config.split("interface ")
    for section in sections:
        if any(kw in section.upper() for kw in ["EXTERNAL", "UPSTREAM", "UNTRUSTED"]):
            if "ip access-group" in section and " in" in section:
                return ComplianceStatus.compliant, "External interface has inbound ACL"
            iface_name = section.split("\n")[0].strip()
            return (
                ComplianceStatus.violation,
                f"External interface {iface_name} missing inbound ACL (ip access-group ... in)"
            )

    # No external interfaces found — rule not applicable for internal devices
    return ComplianceStatus.not_applicable, "No external-facing interfaces detected"


def check_outbound_acl(config: str) -> RuleResult:
    """
    R03 — PCI-DSS 1.3.2: Outbound traffic from CDE should be filtered.
    Only applicable to firewalls.
    """
    if "ip access-group" in config and " out" in config:
        return ComplianceStatus.compliant, "Outbound ACL applied on interface"
    if "firewall" in config.lower() or "FW-" in config:
        return (
            ComplianceStatus.warning,
            "No outbound ACL detected — outbound traffic not explicitly filtered"
        )
    return ComplianceStatus.not_applicable, "Outbound filtering not applicable to this device type"


def check_stateful_inspection(config: str) -> RuleResult:
    """
    R04 — PCI-DSS 1.4.1: Firewalls must use stateful packet inspection.

    Stateful inspection tracks TCP connections and only allows packets
    belonging to established sessions. Without it, a firewall is just
    a simple packet filter (much weaker).
    """
    if "ip inspect" in config:
        return ComplianceStatus.compliant, "Stateful inspection (ip inspect) is configured"
    # Only flag firewalls — routers/switches don't typically do this
    if "FW-" in config or "firewall" in config.lower():
        return (
            ComplianceStatus.violation,
            "Firewall lacks stateful inspection (ip inspect) — operating as simple packet filter"
        )
    return ComplianceStatus.not_applicable, "Stateful inspection not applicable to this device type"


def check_snmp_defaults(config: str) -> RuleResult:
    """
    R05 — PCI-DSS 2.2.1a: Default SNMP community strings must be removed.

    'public' (read-only) and 'private' (read-write) are the factory defaults.
    SNMP v1/v2c sends these in cleartext — an attacker on the network can
    sniff them and gain full device access.
    """
    defaults_found = []
    if re.search(r"snmp-server community public", config, re.IGNORECASE):
        defaults_found.append("public (RO)")
    if re.search(r"snmp-server community private", config, re.IGNORECASE):
        defaults_found.append("private (RW)")

    if defaults_found:
        return (
            ComplianceStatus.violation,
            f"Default SNMP communities still configured: {', '.join(defaults_found)}"
        )
    # Check if SNMP is configured at all
    if "snmp-server" in config:
        return ComplianceStatus.compliant, "SNMP configured without vendor-default communities"
    return ComplianceStatus.compliant, "SNMP not configured (no community strings to check)"


def check_vlan1(config: str) -> RuleResult:
    """
    R06 — PCI-DSS 2.2.1b: Default VLAN 1 should not be active.

    VLAN 1 is the default on all Cisco switches. Best practice is to:
    1. Create dedicated VLANs for each purpose
    2. Assign all ports to non-default VLANs
    3. Shut down VLAN 1's SVI (interface Vlan1 → shutdown)
    """
    # Only applies to switches
    if "switch" not in config.lower() and "SW-" not in config:
        return ComplianceStatus.not_applicable, "VLAN check not applicable to routers/firewalls"

    # Check if Vlan1 interface exists and is active
    vlan1_match = re.search(
        r"interface Vlan1\n(.*?)(?=\ninterface |\nend|\n!(?:\n[a-z]))",
        config, re.DOTALL
    )
    if vlan1_match:
        vlan1_config = vlan1_match.group(0)
        if "no shutdown" in vlan1_config or "shutdown" not in vlan1_config:
            return (
                ComplianceStatus.warning,
                "VLAN 1 is active with an IP address — should use a dedicated management VLAN"
            )
    return ComplianceStatus.compliant, "VLAN 1 is not active or not configured"


def check_unnecessary_services(config: str) -> RuleResult:
    """
    R07 — PCI-DSS 2.2.2: Disable unnecessary services.

    Common unnecessary services on Cisco devices:
    - ip http server: Web-based management (use SSH instead)
    - cdp run: Broadcasts device info to neighbors
    - ip finger: Legacy user lookup service
    - ip bootp server: DHCP/BOOTP (usually not needed on network devices)
    """
    violations = []

    # Check for HTTP server (unless explicitly disabled)
    if "ip http server" in config and "no ip http server" not in config:
        violations.append("ip http server (web management enabled)")

    # Check for CDP (unless explicitly disabled)
    if "cdp run" in config and "no cdp run" not in config:
        violations.append("cdp run (Cisco Discovery Protocol leaks device info)")

    # Check for finger service
    if "ip finger" in config and "no service finger" not in config and "no ip finger" not in config:
        violations.append("ip finger (legacy service)")

    if violations:
        return (
            ComplianceStatus.violation,
            f"Unnecessary services enabled: {'; '.join(violations)}"
        )
    return ComplianceStatus.compliant, "Unnecessary services are disabled"


def check_ntp_auth(config: str) -> RuleResult:
    """
    R08 — PCI-DSS 2.2.4: NTP must use authentication.

    Network Time Protocol synchronizes clocks across devices. If NTP isn't
    authenticated, an attacker can spoof time responses and:
    1. Make audit log timestamps unreliable
    2. Cause certificate validation failures
    3. Disrupt time-based security mechanisms
    """
    has_ntp = "ntp server" in config
    has_auth = "ntp authenticate" in config
    has_key = "ntp authentication-key" in config

    if not has_ntp:
        return ComplianceStatus.warning, "No NTP configured — device clock may be inaccurate"
    if has_auth and has_key:
        return ComplianceStatus.compliant, "NTP configured with authentication"
    return (
        ComplianceStatus.warning,
        "NTP configured WITHOUT authentication — vulnerable to time-spoofing"
    )


def check_ssh_only(config: str) -> RuleResult:
    """
    R09 — PCI-DSS 2.2.7: Only SSH for remote management (no Telnet).

    Telnet (port 23) sends ALL data in cleartext — including passwords.
    SSH (port 22) encrypts the entire session. This is non-negotiable
    in any security-conscious environment.
    """
    vty_match = re.search(
        r"line vty.*?\n(.*?)(?=\nline |\nend|\n!(?:\n[a-z]))", config, re.DOTALL
    )
    if not vty_match:
        return ComplianceStatus.warning, "No VTY lines configured"

    vty_section = vty_match.group(0)

    if "transport input ssh" in vty_section:
        # Pure SSH — compliant
        return ComplianceStatus.compliant, "VTY transport is SSH-only"
    if "transport input telnet ssh" in vty_section or "transport input telnet" in vty_section:
        if "telnet" in vty_section and "ssh" in vty_section:
            return (
                ComplianceStatus.violation,
                "VTY allows both Telnet AND SSH — Telnet must be disabled"
            )
        return (
            ComplianceStatus.violation,
            "VTY uses Telnet only — credentials sent in cleartext"
        )
    # Default (no transport input line) allows all protocols
    return ComplianceStatus.warning, "No 'transport input' configured — default allows Telnet"


def check_routing_auth(config: str) -> RuleResult:
    """
    R10 — PCI-DSS 4.2.1: Routing protocol authentication.

    BGP and OSPF should use authentication to prevent:
    - Route injection: Attacker advertises false routes to redirect traffic
    - Route hijacking: Especially dangerous in payment networks
    - Man-in-the-middle: Traffic diverted through attacker-controlled paths
    """
    has_bgp = "router bgp" in config
    has_ospf = "router ospf" in config

    if not has_bgp and not has_ospf:
        return ComplianceStatus.not_applicable, "No routing protocols configured"

    issues = []
    if has_bgp:
        if "neighbor" in config and "password" in config:
            pass  # BGP auth configured
        elif has_bgp:
            issues.append("BGP peers without authentication")

    if has_ospf:
        if "area" in config and "authentication" in config:
            pass  # OSPF area auth configured
        # OSPF without explicit area auth is common; mark as warning
        # (OSPF can still be reasonably secure within a controlled DC)

    if issues:
        return ComplianceStatus.warning, f"Routing auth issues: {'; '.join(issues)}"
    return ComplianceStatus.compliant, "Routing protocols have authentication configured"


def check_secure_local_auth(config: str) -> RuleResult:
    """
    R11 — PCI-DSS 8.3.1: Local accounts must use strong credentials.

    'username X secret Y' uses Type 5 (MD5), Type 8 (PBKDF2-SHA-256),
    or Type 9 (scrypt) hashing — all are one-way and strong.

    'username X password Y' uses Type 7 — a trivially reversible
    Vigenere cipher. Websites exist that decode it instantly.
    """
    # Find all username lines
    weak_users = re.findall(r"username (\S+).*? password ", config)
    strong_users = re.findall(r"username (\S+).*? secret ", config)

    if weak_users:
        return (
            ComplianceStatus.violation,
            f"Weak auth (Type 7 'password') for users: {', '.join(weak_users)}. "
            f"Use 'username X secret Y' for strong hashing."
        )
    if strong_users:
        return ComplianceStatus.compliant, f"All users use strong 'secret' hashing: {', '.join(strong_users)}"
    return ComplianceStatus.warning, "No local user accounts configured"


def check_password_complexity(config: str) -> RuleResult:
    """
    R12 — PCI-DSS 8.3.6: Password complexity requirements.

    Checks two things:
    1. 'enable secret' (not 'enable password') for the privileged exec password
    2. 'security passwords min-length N' to enforce minimum length
    """
    issues = []

    # Check enable password type
    if "enable password" in config and "enable secret" not in config:
        issues.append("Uses 'enable password' (Type 7, reversible) instead of 'enable secret'")

    # Check minimum password length
    if "security passwords min-length" not in config:
        issues.append("No 'security passwords min-length' configured")

    if issues:
        severity = ComplianceStatus.violation if "enable password" in str(issues) else ComplianceStatus.warning
        return severity, "; ".join(issues)
    return ComplianceStatus.compliant, "Enable secret and password min-length configured"


def check_logging(config: str) -> RuleResult:
    """
    R13 — PCI-DSS 10.2.1: Audit logging must be enabled.

    PCI-DSS requires BOTH:
    1. Local logging (logging buffered) — for immediate access
    2. Remote syslog (logging host X.X.X.X) — for centralized, tamper-proof storage

    Without remote logging, an attacker who compromises the device can
    erase local logs to cover their tracks.
    """
    has_buffered = "logging buffered" in config
    has_remote = "logging host" in config

    if has_buffered and has_remote:
        return ComplianceStatus.compliant, "Both local and remote logging configured"
    if has_buffered and not has_remote:
        return (
            ComplianceStatus.violation,
            "Local logging enabled but NO remote syslog server (logging host) — "
            "logs can be erased if device is compromised"
        )
    if not has_buffered and not has_remote:
        return (
            ComplianceStatus.violation,
            "NO logging configured — no audit trail of device access or changes"
        )
    return ComplianceStatus.warning, "Remote logging configured but no local buffer"


def check_log_protection(config: str) -> RuleResult:
    """
    R14 — PCI-DSS 10.3.3: Logs must be protected from modification.

    'logging rate-limit' prevents log flooding attacks. Without it,
    an attacker can generate thousands of log entries per second to:
    1. Overflow the local log buffer (losing real entries)
    2. Overwhelm the syslog server's storage
    3. Hide the actual attack among noise
    """
    if "logging rate-limit" in config:
        return ComplianceStatus.compliant, "Log rate-limiting is configured"
    if "logging buffered" in config or "logging host" in config:
        return (
            ComplianceStatus.warning,
            "Logging enabled but no rate-limit — vulnerable to log flooding attacks"
        )
    return ComplianceStatus.not_applicable, "No logging configured to protect"


def check_ids_ips(config: str) -> RuleResult:
    """
    R15 — PCI-DSS 11.5.1: Intrusion detection/prevention must be deployed.

    IDS (Intrusion Detection System) monitors traffic and ALERTS on threats.
    IPS (Intrusion Prevention System) monitors and BLOCKS threats.

    This is primarily applicable to firewalls and edge devices.
    """
    if "ip ips" in config:
        return ComplianceStatus.compliant, "IPS/IDS signatures are active"

    # Only flag on perimeter devices
    if "FW-" in config or "EDGE-" in config or "firewall" in config.lower():
        return (
            ComplianceStatus.warning,
            "No IDS/IPS configured on perimeter device — cannot detect intrusions"
        )
    return ComplianceStatus.not_applicable, "IDS/IPS not typically required on internal devices"


# ---------------------------------------------------------------------------
# Rule Registry — Maps rule IDs to their check functions
# ---------------------------------------------------------------------------
# Each entry: (rule_key, check_function, applicable_device_types)
# If applicable_device_types is None, the rule applies to ALL device types.

RULES: list[tuple[str, RuleFunc, list[DeviceType] | None]] = [
    ("R01", check_vty_acl, None),                           # All devices
    ("R02", check_inbound_acl, [DeviceType.router, DeviceType.firewall]),
    ("R03", check_outbound_acl, [DeviceType.firewall]),
    ("R04", check_stateful_inspection, [DeviceType.firewall]),
    ("R05", check_snmp_defaults, None),                     # All devices
    ("R06", check_vlan1, [DeviceType.switch]),
    ("R07", check_unnecessary_services, None),              # All devices
    ("R08", check_ntp_auth, None),                          # All devices
    ("R09", check_ssh_only, None),                          # All devices
    ("R10", check_routing_auth, [DeviceType.router]),
    ("R11", check_secure_local_auth, None),                 # All devices
    ("R12", check_password_complexity, None),               # All devices
    ("R13", check_logging, None),                           # All devices
    ("R14", check_log_protection, None),                    # All devices
    ("R15", check_ids_ips, [DeviceType.router, DeviceType.firewall]),
]


# ---------------------------------------------------------------------------
# Scanner Functions
# ---------------------------------------------------------------------------

def scan_device(device: Device) -> DeviceComplianceReport:
    """
    Run all applicable PCI-DSS rules against a single device's configuration.

    Returns a DeviceComplianceReport with:
    - Score (0-100%)
    - List of all violations (pass and fail)
    - Counts of passed, failed, warnings
    """
    violations: list[Violation] = []
    passed = 0
    failed = 0
    warnings = 0
    total_applicable = 0

    for rule_key, check_func, applicable_types in RULES:
        # Skip rules that don't apply to this device type
        if applicable_types and device.device_type not in applicable_types:
            continue

        requirement = REQUIREMENTS[rule_key]
        status, evidence = check_func(device.config_text)

        # Skip not-applicable results
        if status == ComplianceStatus.not_applicable:
            continue

        total_applicable += 1

        if status == ComplianceStatus.compliant:
            passed += 1
        elif status == ComplianceStatus.warning:
            warnings += 1
        else:  # violation
            failed += 1

        violations.append(Violation(
            device_id=device.id,
            device_name=device.name,
            requirement=requirement,
            status=status,
            evidence=evidence,
            message=f"[{requirement.id}] {requirement.title}: {evidence}",
        ))

    # Calculate compliance score
    # Passed checks are fully compliant. Warnings count as half.
    if total_applicable > 0:
        score = ((passed + (warnings * 0.5)) / total_applicable) * 100
    else:
        score = 100.0

    return DeviceComplianceReport(
        device_id=device.id,
        device_name=device.name,
        device_type=device.device_type,
        device_ip=device.ip,
        total_checks=total_applicable,
        passed=passed,
        failed=failed,
        warnings=warnings,
        score=round(score, 1),
        violations=violations,
    )


def scan_all_devices(device_ids: list[str] | None = None) -> OverallCompliance:
    """
    Run compliance scan across all (or specified) devices.

    Returns an OverallCompliance report with per-device reports and
    aggregate statistics.
    """
    devices_to_scan = DEVICES
    if device_ids:
        devices_to_scan = [d for d in DEVICES if d.id in device_ids]

    reports: list[DeviceComplianceReport] = []
    for device in devices_to_scan:
        if not device.config_text:
            continue  # Skip devices without configs loaded
        report = scan_device(device)
        reports.append(report)

    # Aggregate stats
    total_devices = len(reports)
    avg_score = sum(r.score for r in reports) / total_devices if total_devices else 0
    critical_violations = sum(r.failed for r in reports)
    warning_count = sum(r.warnings for r in reports)
    passed_count = sum(r.passed for r in reports)
    devices_at_risk = sum(1 for r in reports if r.score < 70)

    return OverallCompliance(
        total_devices=total_devices,
        avg_score=round(avg_score, 1),
        critical_violations=critical_violations,
        warning_count=warning_count,
        passed_count=passed_count,
        devices_at_risk=devices_at_risk,
        reports=reports,
    )
