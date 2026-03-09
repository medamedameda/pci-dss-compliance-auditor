# PCI-DSS Compliance Auditor

AI-powered network configuration compliance scanner that audits device configs against PCI-DSS v4.0 requirements — the security standard that governs payment networks like Visa, Mastercard, and Amex.

- Scans 6 simulated data center devices (routers, switches, firewall)
- Checks 15 PCI-DSS rules covering network security, encryption, access control, logging
- Scores each device 0-100% with violation/warning/pass breakdown
- AI explains WHY each violation matters — with Visa-specific payment network context
- SVG topology map shows compliance heatmap across the network

## Quick Start

**Prerequisites**: Python 3.10+, Node.js 18+

```bash
# Backend
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8001

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

Open **http://localhost:5174** → Click **Run Scan** → Click a device → Click **Analyze with AI**

Optional: Add `OPENAI_API_KEY=sk-...` to `backend/.env` for live AI (works without it using mock analysis).

## Architecture

```
┌─────────────────────────────────────────────────────┐
│  React Frontend (TypeScript + Tailwind v4)          │
│  ┌──────────┐ ┌──────────────┐ ┌──────────────────┐│
│  │DeviceList │ │ViolationDetail│ │ComplianceTopology││
│  │ (scores)  │ │ (AI analysis)│ │ (SVG heatmap)   ││
│  └──────────┘ └──────────────┘ └──────────────────┘│
├──────────────────── REST API ───────────────────────┤
│  FastAPI Backend (Python)                           │
│  ┌──────────┐ ┌──────────────┐ ┌──────────────────┐│
│  │  Sample   │ │  PCI-DSS     │ │  AI Analyzer     ││
│  │  Configs  │ │  Rule Engine │ │  (GPT-4o-mini)   ││
│  └──────────┘ └──────────────┘ └──────────────────┘│
└─────────────────────────────────────────────────────┘
```

## Simulated Devices

| Device | Type | Expected Score | Key Violations |
|--------|------|---------------|----------------|
| FW-EXTERNAL-01 | Firewall | ~92% | ICMP allowed, no log rate-limit |
| CORE-RTR-01 | Router | ~91% | No remote syslog, NTP unauthenticated |
| DIST-SW-01 | Switch | ~90% | VLAN 1 active, no 802.1X |
| CORE-RTR-02 | Router | ~85% | Default SNMP community, no VTY ACL |
| EDGE-RTR-01 | Router | ~67% | Telnet enabled, no inbound ACL, HTTP on |
| ACCESS-SW-01 | Switch | ~40% | Telnet only, default SNMP, no logging, no port security |

## PCI-DSS Requirements Checked

| # | PCI-DSS | What It Checks |
|---|---------|---------------|
| R01 | 1.2.1 | VTY access control (ACL on management lines) |
| R02 | 1.3.1 | Inbound traffic filtering on external interfaces |
| R03 | 1.3.2 | Outbound traffic filtering from CDE |
| R04 | 1.4.1 | Stateful inspection on firewalls |
| R05 | 2.2.1a | No default SNMP communities (public/private) |
| R06 | 2.2.1b | Default VLAN 1 not in use |
| R07 | 2.2.2 | Unnecessary services disabled (HTTP, CDP) |
| R08 | 2.2.4 | NTP authentication enabled |
| R09 | 2.2.7 | SSH-only management (no Telnet) |
| R10 | 4.2.1 | Routing protocol authentication (BGP/OSPF) |
| R11 | 8.3.1 | Secure local auth (secret, not password) |
| R12 | 8.3.6 | Password complexity enforcement |
| R13 | 10.2.1 | Audit logging (local + remote syslog) |
| R14 | 10.3.3 | Log protection (rate limiting) |
| R15 | 11.5.1 | IDS/IPS deployed on perimeter |

## Architecture Decisions

1. **Rule-based engine, not ML** — PCI-DSS compliance is deterministic. A config either has an ACL or it doesn't. Rules are transparent and auditable — exactly what QSAs need.

2. **AI for explanation, not detection** — The scanner catches violations deterministically; GPT-4o-mini adds the "why" and "how to fix" layer. This mirrors how real compliance tools work.

3. **Cisco IOS config format** — Industry standard read by network engineers daily. Demonstrates real-world config parsing skills.

4. **Per-device scoring** — Matches how PCI-DSS assessments actually work. QSAs evaluate each system component individually.

5. **Visa-specific AI context** — The `visa_context` field in AI responses differentiates this from generic tools and shows domain understanding.

## Future Roadmap

- **Real Config Ingestion** — Use NAPALM or Netmiko to SSH into live devices and pull running configs
- **Multi-Framework Support** — Add SOC 2, HIPAA, and CIS Benchmark rule sets alongside PCI-DSS
- **Automated Remediation** — Generate and push fix configs directly to devices via SSH
- **Continuous Compliance** — Schedule periodic scans, track compliance score trends over time
- **Report Generation** — Export PDF/CSV compliance reports for QSA audits

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python, FastAPI, Pydantic v2, OpenAI |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS v4 |
| AI | GPT-4o-mini (with mock fallback) |
| Data | In-memory (synthetic Cisco IOS configs) |
