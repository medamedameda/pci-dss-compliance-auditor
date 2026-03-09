"""
AI-Powered Violation Analyzer
==============================

Uses OpenAI GPT-4o-mini to generate detailed explanations for PCI-DSS
violations found by the rule engine (scanner.py).

Design Decision: AI for EXPLANATION, not DETECTION.
The scanner catches violations deterministically (rule-based). The AI layer
adds context that a rule engine can't easily generate:
  1. WHY this violation matters (risk explanation)
  2. How it impacts VISA SPECIFICALLY (payment network context)
  3. Exact Cisco IOS commands to fix it
  4. Technical deep-dive for learning

This separation mirrors how real compliance tools work:
  - Scanner = automated assessment tool (Nessus, Qualys)
  - AI = the human QSA who explains findings to the engineering team

Mock Analysis Fallback:
When no OpenAI API key is configured, the system returns pre-written
analysis for each rule type. This ensures the demo works without any
API costs — critical for a portfolio project you'll run repeatedly.
"""

from __future__ import annotations

import json
import os
from typing import Optional

from dotenv import load_dotenv

from models.schemas import AIExplanation, Violation

load_dotenv()

# ---------------------------------------------------------------------------
# Analysis Cache
# ---------------------------------------------------------------------------
# Cache AI responses by (device_id, requirement_id) to avoid redundant calls.
# In production, this would be Redis or a database. For a portfolio demo,
# in-memory dict is fine since data resets on restart.
_analysis_cache: dict[str, AIExplanation] = {}


def _cache_key(violation: Violation) -> str:
    """Generate a unique cache key for a violation."""
    return f"{violation.device_id}:{violation.requirement.id}"


# ---------------------------------------------------------------------------
# System Prompt — Frames the AI as a PCI-DSS expert
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are a senior PCI-DSS Qualified Security Assessor (QSA) with 15+ years of
experience auditing payment network infrastructure. You specialize in:

- Cisco IOS/IOS-XE network device configuration security
- PCI-DSS v4.0 requirements interpretation and remediation
- Payment processing network architecture (VisaNet, card transaction flows)
- Network segmentation and cardholder data environment (CDE) isolation

When analyzing a compliance violation, you provide:
1. A clear explanation of WHY this matters (business risk, not just technical)
2. The SPECIFIC impact on a payment processing network like Visa's
3. EXACT Cisco IOS commands to remediate the violation
4. A technical deep-dive suitable for a network engineer learning PCI-DSS

IMPORTANT: Always respond in valid JSON with exactly these fields:
{
  "why_it_matters": "Plain-language risk explanation",
  "visa_context": "Specific impact on payment processing networks",
  "fix_commands": ["command 1", "command 2"],
  "explanation": "Technical deep-dive"
}
"""


# ---------------------------------------------------------------------------
# OpenAI Integration
# ---------------------------------------------------------------------------

async def _call_openai(violation: Violation, api_key: str) -> AIExplanation:
    """
    Call OpenAI GPT-4o-mini to analyze a specific violation.

    Uses structured JSON output format for reliable parsing.
    Temperature 0.3 = factual, consistent responses (not creative).
    """
    # Lazy import to avoid loading openai if not needed
    from openai import AsyncOpenAI

    client = AsyncOpenAI(api_key=api_key)

    user_prompt = f"""Analyze this PCI-DSS compliance violation found on a network device:

Device: {violation.device_name} ({violation.device_id})
PCI-DSS Requirement: {violation.requirement.id} — {violation.requirement.title}
Requirement Description: {violation.requirement.description}
Finding Status: {violation.status.value}
Evidence: {violation.evidence}

Provide your analysis as a QSA would present it to a network engineering team."""

    response = await client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        temperature=0.3,
        max_tokens=800,
        response_format={"type": "json_object"},
    )

    content = response.choices[0].message.content
    if not content:
        raise ValueError("Empty response from OpenAI")

    data = json.loads(content)
    return AIExplanation(
        why_it_matters=data.get("why_it_matters", ""),
        visa_context=data.get("visa_context", ""),
        fix_commands=data.get("fix_commands", []),
        explanation=data.get("explanation", ""),
    )


# ---------------------------------------------------------------------------
# Mock Analysis — Pre-written responses for each rule type
# ---------------------------------------------------------------------------
# These provide realistic analysis when no API key is configured.
# Pattern-matched on the requirement ID.

MOCK_ANALYSES: dict[str, AIExplanation] = {
    "1.2.1": AIExplanation(
        why_it_matters=(
            "Without an access-class ACL on VTY lines, any device on the network "
            "can attempt SSH login to this router. An attacker who gains access to "
            "any internal subnet can brute-force admin credentials."
        ),
        visa_context=(
            "In a payment processing environment like VisaNet, unauthorized access "
            "to a core router could allow an attacker to modify routing tables, "
            "redirect transaction traffic, or exfiltrate cardholder data. VTY access "
            "should be restricted to the dedicated network management VLAN only."
        ),
        fix_commands=[
            "ip access-list standard VTY_ACCESS",
            " permit 10.5.0.0 0.0.0.255",
            " deny any log",
            "line vty 0 4",
            " access-class VTY_ACCESS in",
        ],
        explanation=(
            "VTY (Virtual Terminal) lines are the logical ports on a Cisco device "
            "that accept remote connections (SSH/Telnet). By default, they accept "
            "connections from ANY source IP. The 'access-class' command applies an "
            "ACL that restricts which source IPs can even attempt a connection. "
            "Combined with SSH-only transport, this provides defense-in-depth: "
            "even if an attacker knows the password, they can't connect unless "
            "they're on the management subnet."
        ),
    ),
    "1.3.1": AIExplanation(
        why_it_matters=(
            "An external-facing interface without an inbound ACL allows ALL internet "
            "traffic to reach the internal network. This is the most critical "
            "violation possible — it's essentially an open door to the CDE."
        ),
        visa_context=(
            "For Visa's payment infrastructure, an unfiltered external interface "
            "would allow attackers to directly probe internal payment processing "
            "servers, attempt SQL injection against transaction databases, or launch "
            "DDoS attacks against the authorization network. Every second of exposure "
            "risks compromise of millions of card transactions."
        ),
        fix_commands=[
            "ip access-list extended INBOUND_FILTER",
            " permit tcp any 10.100.0.0 0.0.0.255 eq 443",
            " permit tcp any any established",
            " deny ip any any log",
            "interface GigabitEthernet0/1",
            " ip access-group INBOUND_FILTER in",
        ],
        explanation=(
            "An ACL (Access Control List) on the inbound direction of an external "
            "interface acts as the first line of defense. It inspects every packet "
            "arriving from the internet and only allows traffic that matches "
            "explicitly permitted rules. The 'deny ip any any log' at the end "
            "drops and logs everything else. The 'established' keyword allows "
            "return traffic for connections initiated from inside (stateful-like "
            "behavior). Without this ACL, the router forwards ALL packets — "
            "including malicious ones — into the internal network."
        ),
    ),
    "2.2.1a": AIExplanation(
        why_it_matters=(
            "Default SNMP community strings ('public'/'private') are the #1 most "
            "exploited misconfiguration in network devices. They're listed in every "
            "penetration testing cheatsheet and vulnerability scanner."
        ),
        visa_context=(
            "SNMP with the 'private' (RW) community string gives an attacker FULL "
            "read-write access to the device configuration — remotely. They could "
            "modify ACLs to open access to the CDE, change routing to redirect "
            "transaction traffic, or add backdoor accounts. In a PCI-DSS audit, "
            "this is an automatic fail that stops the assessment."
        ),
        fix_commands=[
            "no snmp-server community public",
            "no snmp-server community private",
            "snmp-server group MONITORING v3 priv",
            "snmp-server user snmpmon MONITORING v3 auth sha AuthPass123 priv aes 128 PrivPass456",
        ],
        explanation=(
            "SNMP (Simple Network Management Protocol) v1 and v2c use 'community "
            "strings' as passwords — sent in cleartext over the network. 'public' "
            "(read-only) and 'private' (read-write) are factory defaults known to "
            "everyone. SNMPv3 adds authentication (SHA/MD5) and encryption (AES) "
            "to the protocol, making it secure for production use. The remediation "
            "removes the default communities and configures SNMPv3 with auth+priv "
            "(the strongest security level)."
        ),
    ),
    "2.2.1b": AIExplanation(
        why_it_matters=(
            "VLAN 1 is the default VLAN on all Cisco switches. All ports start in "
            "VLAN 1, and management protocols (CDP, VTP, STP) use it by default. "
            "Leaving it active increases the attack surface."
        ),
        visa_context=(
            "In a PCI-DSS environment, network segmentation is the primary defense "
            "for isolating the CDE. If VLAN 1 is active and carries traffic, it "
            "could bridge the gap between the CDE and other network segments, "
            "violating the segmentation requirement. During a QSA audit, this would "
            "expand the 'in-scope' assessment to include more systems."
        ),
        fix_commands=[
            "interface Vlan1",
            " shutdown",
            " no ip address",
            "! Move management to a dedicated VLAN:",
            "interface Vlan200",
            " ip address 10.200.0.1 255.255.255.0",
            " no shutdown",
        ],
        explanation=(
            "VLAN 1 has special significance in Cisco's architecture. Control "
            "plane protocols like CDP (Cisco Discovery Protocol), VTP (VLAN "
            "Trunking Protocol), and STP BPDUs (Spanning Tree Protocol) use VLAN 1 "
            "by default. Because it's the factory default, any newly connected "
            "device automatically joins VLAN 1 — potentially gaining access to "
            "the same broadcast domain as management interfaces. Best practice: "
            "create dedicated VLANs for each function and shut down VLAN 1."
        ),
    ),
    "2.2.2": AIExplanation(
        why_it_matters=(
            "Every enabled service is a potential attack vector. The HTTP server "
            "provides a web interface that may have vulnerabilities. CDP broadcasts "
            "device information to anyone on the local network."
        ),
        visa_context=(
            "In Visa's payment network, minimizing the attack surface is critical. "
            "An attacker who discovers CDP broadcasts can map the entire network "
            "topology without any authentication — learning device types, IOS "
            "versions, and IP addresses. The HTTP server could be exploited via "
            "web vulnerabilities to gain device access."
        ),
        fix_commands=[
            "no ip http server",
            "no ip http secure-server",
            "no cdp run",
            "no service finger",
            "no ip bootp server",
        ],
        explanation=(
            "The principle of least privilege extends to network services. Each "
            "running service consumes memory, may have undiscovered CVEs, and "
            "provides an attacker with information or access. CDP (Cisco Discovery "
            "Protocol) is particularly dangerous because it operates at Layer 2 "
            "and broadcasts the device's hostname, IP, IOS version, and platform "
            "to all directly-connected neighbors — perfect for reconnaissance."
        ),
    ),
    "2.2.4": AIExplanation(
        why_it_matters=(
            "NTP without authentication is vulnerable to time-spoofing attacks. "
            "An attacker can send fake NTP responses to desynchronize device "
            "clocks, making audit log timestamps unreliable."
        ),
        visa_context=(
            "Accurate timestamps are essential for transaction processing and "
            "forensic investigation. If device clocks are skewed, correlating "
            "events across devices during an incident becomes nearly impossible. "
            "For PCI-DSS, audit log integrity depends on accurate time — skewed "
            "timestamps could invalidate an entire forensic investigation."
        ),
        fix_commands=[
            "ntp authenticate",
            "ntp authentication-key 1 md5 SecureNtpKey123",
            "ntp trusted-key 1",
            "ntp server 10.10.10.10 key 1",
        ],
        explanation=(
            "NTP (Network Time Protocol) synchronizes clocks across all network "
            "devices. Without authentication, an attacker can perform a 'time "
            "shifting' attack by responding to NTP requests with false timestamps. "
            "The 'ntp authenticate' command enables authentication. 'ntp "
            "authentication-key' defines a shared secret, and 'ntp trusted-key' "
            "marks which keys are valid. The NTP server must also be configured "
            "with the matching key."
        ),
    ),
    "2.2.7": AIExplanation(
        why_it_matters=(
            "Telnet transmits ALL data in cleartext — including admin usernames "
            "and passwords. Anyone with a packet sniffer on the network path can "
            "capture credentials in seconds."
        ),
        visa_context=(
            "In a payment processing environment, compromised network device "
            "credentials give an attacker the ability to modify ACLs, change "
            "routing, and access the CDE. Telnet usage on any device in-scope for "
            "PCI-DSS is an automatic finding that most QSAs flag as critical."
        ),
        fix_commands=[
            "line vty 0 4",
            " transport input ssh",
            "ip ssh version 2",
            "ip ssh time-out 60",
            "ip ssh authentication-retries 3",
            "crypto key generate rsa modulus 2048",
        ],
        explanation=(
            "SSH (Secure Shell) encrypts the entire management session using "
            "public-key cryptography. SSHv2 is required (v1 has known "
            "vulnerabilities). The 'transport input ssh' command restricts VTY "
            "lines to SSH-only, completely disabling Telnet. The RSA key "
            "generation (2048-bit minimum) creates the server's identity key "
            "for the SSH handshake."
        ),
    ),
    "8.3.1": AIExplanation(
        why_it_matters=(
            "Accounts using 'password' (Type 7) encryption store credentials in a "
            "format that can be decoded instantly — the algorithm is publicly known "
            "and websites exist to reverse it."
        ),
        visa_context=(
            "If a config backup is leaked or an attacker gains read access to the "
            "device config, all Type 7 passwords are immediately compromised. This "
            "could give them admin access to devices handling payment traffic. "
            "Visa's security teams regularly scan for Type 7 passwords in configs."
        ),
        fix_commands=[
            "no username admin password cisco123",
            "username admin privilege 15 secret StrongP@ss2024!",
            "username netops privilege 7 secret N3t0psSecure!",
        ],
        explanation=(
            "Cisco Type 7 encryption uses a Vigenere cipher with a known seed — "
            "it was never designed to be secure, only to prevent casual shoulder "
            "surfing. Type 5 uses MD5 hashing, Type 8 uses PBKDF2-SHA-256, and "
            "Type 9 uses scrypt — all are computationally expensive to crack. "
            "The 'secret' keyword in IOS triggers these strong hash types."
        ),
    ),
    "8.3.6": AIExplanation(
        why_it_matters=(
            "Without minimum password length enforcement, users can set weak "
            "passwords like 'cisco' or '1234'. Combined with 'enable password' "
            "(Type 7), this makes brute-force attacks trivial."
        ),
        visa_context=(
            "PCI-DSS v4.0 requires passwords to be at least 12 characters for "
            "system components. Visa's internal standard is often stricter. Weak "
            "enable passwords on network devices are among the first things "
            "penetration testers check during PCI assessments."
        ),
        fix_commands=[
            "no enable password",
            "enable secret 9 StrongEnableP@ss!",
            "security passwords min-length 12",
        ],
        explanation=(
            "'enable password' uses Type 7 encoding (reversible). 'enable secret' "
            "uses Type 5/8/9 hashing (one-way). The 'security passwords min-length' "
            "command enforces a minimum character count for ALL passwords set on "
            "the device. Note: Type 9 (scrypt) is the strongest option on modern "
            "IOS versions and should be preferred."
        ),
    ),
    "10.2.1": AIExplanation(
        why_it_matters=(
            "Without logging, there is NO audit trail. If the device is compromised, "
            "there's no way to determine what happened, when, or by whom. This "
            "makes incident response and forensics impossible."
        ),
        visa_context=(
            "PCI-DSS Requirement 10 is extensive and detailed. For Visa, audit "
            "logs are the primary evidence during breach investigations. Without "
            "remote syslog, an attacker who compromises a device can erase local "
            "logs to cover their tracks. Centralized logging to a hardened SIEM "
            "ensures logs survive even if the device is fully compromised."
        ),
        fix_commands=[
            "logging buffered 65536 informational",
            "logging host 10.10.10.50",
            "logging trap informational",
            "logging source-interface Loopback0",
            "service timestamps log datetime msec localtime show-timezone",
        ],
        explanation=(
            "Cisco IOS supports multiple logging destinations. 'logging buffered' "
            "stores logs in device RAM (fast but limited and volatile). 'logging "
            "host' sends copies to a remote syslog server via UDP 514. The "
            "'logging trap' level controls what severity goes to the syslog server. "
            "'informational' (level 6) captures most useful events. 'service "
            "timestamps' ensures every log entry has millisecond-precision time."
        ),
    ),
    "10.3.3": AIExplanation(
        why_it_matters=(
            "Without rate limiting, an attacker can flood the logging system. "
            "This can overflow local buffers, overwhelm the syslog server, and "
            "hide real attacks among thousands of noise entries."
        ),
        visa_context=(
            "During a card data breach, forensic investigators rely on complete "
            "and intact logs. If logs were flooded and overwritten during the "
            "attack, critical evidence is lost. Visa's Incident Response team "
            "requires complete log retention for breach analysis."
        ),
        fix_commands=[
            "logging rate-limit console 10",
            "logging rate-limit all 100",
        ],
        explanation=(
            "'logging rate-limit' caps how many messages per second the device "
            "processes. 'console 10' limits console output to 10 msg/sec. "
            "'all 100' limits total logging throughput. This prevents a log "
            "flooding attack from consuming all device CPU and storage while "
            "still allowing legitimate events through."
        ),
    ),
    "1.2.5": AIExplanation(
        why_it_matters=(
            "Allowing ICMP from any source enables network reconnaissance (ping "
            "sweeps), can be used for denial-of-service (ping floods), and may "
            "enable ICMP tunneling for data exfiltration."
        ),
        visa_context=(
            "In Visa's network, ICMP should be restricted to specific monitoring "
            "hosts only. Unrestricted ICMP from the internet allows attackers to "
            "map internal hosts and potentially tunnel data out of the CDE."
        ),
        fix_commands=[
            "! Replace 'permit icmp any any' with specific monitoring hosts:",
            "no permit icmp any any",
            "permit icmp 10.10.10.0 0.0.0.255 any echo",
            "permit icmp any any echo-reply",
            "permit icmp any any unreachable",
        ],
        explanation=(
            "ICMP (Internet Control Message Protocol) is used for diagnostics "
            "like ping and traceroute, but it can also be abused. ICMP tunneling "
            "encodes data in echo request/reply packets to bypass firewalls. "
            "Best practice: allow ICMP only from trusted monitoring subnets and "
            "only specific types (echo-reply, unreachable, time-exceeded)."
        ),
    ),
    "4.2.1": AIExplanation(
        why_it_matters=(
            "Routing protocols without authentication allow anyone who can reach "
            "the router to inject false routes. This can redirect traffic through "
            "an attacker-controlled path."
        ),
        visa_context=(
            "Route hijacking in a payment network could redirect credit card "
            "transactions through a man-in-the-middle, allowing the attacker to "
            "capture cardholder data in transit. BGP hijacking has been used in "
            "real-world cryptocurrency and financial attacks."
        ),
        fix_commands=[
            "router bgp 65001",
            " neighbor 10.0.0.2 password SecureBgpKey!",
            "router ospf 1",
            " area 0 authentication message-digest",
            " interface GigabitEthernet0/0",
            "  ip ospf message-digest-key 1 md5 OspfKey123",
        ],
        explanation=(
            "BGP uses TCP MD5 signatures (RFC 2385) to authenticate peer sessions. "
            "OSPF supports plaintext, MD5, and SHA authentication per interface or "
            "area. Without authentication, an attacker can: 1) establish a BGP "
            "session and advertise false routes, 2) inject OSPF LSAs to create "
            "routing loops or blackholes. In both cases, the goal is to redirect "
            "traffic to a location the attacker controls."
        ),
    ),
    "11.5.1": AIExplanation(
        why_it_matters=(
            "Without IDS/IPS, the network cannot detect active attacks. Firewall "
            "ACLs block known-bad traffic, but IDS/IPS detects attack patterns "
            "and anomalies that static rules miss."
        ),
        visa_context=(
            "Visa requires intrusion detection on all perimeter devices. Without "
            "it, zero-day exploits and novel attack vectors pass through ACLs "
            "undetected. IPS can also block attacks in real-time, reducing the "
            "window of exposure for cardholder data."
        ),
        fix_commands=[
            "ip ips signature-category",
            " category all",
            "  retired false",
            "ip ips name IPS_POLICY",
            "interface GigabitEthernet0/0",
            " ip ips IPS_POLICY in",
        ],
        explanation=(
            "Cisco IOS IPS (Intrusion Prevention System) uses signature-based "
            "detection. Signatures are patterns matching known attack traffic "
            "(e.g., buffer overflows, SQL injection in HTTP). 'retired false' "
            "activates all signatures. The IPS policy is applied per-interface "
            "and direction. Modern deployments typically use dedicated IPS "
            "appliances (Cisco Firepower) rather than IOS-integrated IPS, but "
            "the concept is the same."
        ),
    ),
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def analyze_violation(violation: Violation) -> AIExplanation:
    """
    Get AI-powered analysis for a specific PCI-DSS violation.

    Checks cache first, then tries OpenAI, then falls back to mock analysis.
    This mirrors the same pattern from Project 1 (Incident Response).
    """
    cache_key = _cache_key(violation)

    # Check cache
    if cache_key in _analysis_cache:
        return _analysis_cache[cache_key]

    # Try OpenAI if API key is configured
    api_key = os.getenv("OPENAI_API_KEY", "")
    if api_key and not api_key.startswith("sk-your"):
        try:
            analysis = await _call_openai(violation, api_key)
            _analysis_cache[cache_key] = analysis
            return analysis
        except Exception as e:
            print(f"OpenAI call failed, using mock: {e}")

    # Fall back to mock analysis
    analysis = _mock_analysis(violation)
    _analysis_cache[cache_key] = analysis
    return analysis


def _mock_analysis(violation: Violation) -> AIExplanation:
    """
    Return pre-written analysis based on the requirement ID.
    Falls back to a generic response if no mock exists for this rule.
    """
    req_id = violation.requirement.id
    if req_id in MOCK_ANALYSES:
        return MOCK_ANALYSES[req_id]

    # Generic fallback
    return AIExplanation(
        why_it_matters=(
            f"This device does not meet PCI-DSS requirement {req_id} "
            f"({violation.requirement.title}). This gap could be exploited "
            f"by an attacker to compromise network security."
        ),
        visa_context=(
            f"For a payment processing network like Visa's, non-compliance with "
            f"requirement {req_id} could result in audit failure, increased "
            f"transaction fraud risk, and potential fines from the card brands."
        ),
        fix_commands=[
            f"! Refer to PCI-DSS v4.0 requirement {req_id} for remediation guidance",
        ],
        explanation=(
            f"PCI-DSS requirement {req_id} ({violation.requirement.title}) "
            f"addresses: {violation.requirement.description}"
        ),
    )
