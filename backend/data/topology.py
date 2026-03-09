"""
Network Topology — Simulated Data Center (Ashburn, VA)
======================================================

Same 6-device, 3-tier data center topology as Project 1 (Incident Response).
Reusing this topology shows portfolio consistency and lets interviewers see
how the same network is evaluated from different angles:
  - Project 1: "What happens when things break?" (incident response)
  - Project 2: "Are we configured securely?" (compliance auditing)

Topology layout:
                     ┌─────────────────┐
                     │  FW-EXTERNAL-01  │   ← Perimeter / Security
                     └────────┬────────┘
                              │
                     ┌────────┴────────┐
                     │   EDGE-RTR-01    │   ← Edge / BGP peering
                     └────────┬────────┘
                              │
              ┌───────────────┼───────────────┐
     ┌────────┴────────┐              ┌───────┴─────────┐
     │   CORE-RTR-01    │──────────────│   CORE-RTR-02    │  ← Core / Backbone
     └────────┬────────┘              └───────┬─────────┘
              │                                │
              └───────────┬────────────────────┘
                 ┌────────┴────────┐
                 │   DIST-SW-01     │   ← Distribution / Policy
                 └────────┬────────┘
                          │
                 ┌────────┴────────┐
                 │  ACCESS-SW-01    │   ← Access / Server-facing
                 └─────────────────┘
"""

from models.schemas import Device, DeviceType, DeviceSummary, Link


# ---------------------------------------------------------------------------
# Device Definitions
# ---------------------------------------------------------------------------
# Each device represents a real role in a Visa-class payment processing DC.
# The config_text is populated separately in configs.py to keep this file
# focused on topology structure.

DEVICES: list[Device] = [
    Device(
        id="rtr-core-01",
        name="CORE-RTR-01",
        device_type=DeviceType.router,
        ip="10.0.0.1",
        # Core routers form the backbone of the DC network.
        # All inter-VLAN routing and major traffic flows pass through here.
        # In PCI-DSS terms, core routers are "in-scope" because they route
        # traffic between the CDE and other network segments.
    ),
    Device(
        id="rtr-core-02",
        name="CORE-RTR-02",
        device_type=DeviceType.router,
        ip="10.0.0.2",
        # Redundant core router — provides failover if CORE-RTR-01 goes down.
        # PCI-DSS Req 1.3.4: Ensure redundancy doesn't bypass security controls.
    ),
    Device(
        id="rtr-edge-01",
        name="EDGE-RTR-01",
        device_type=DeviceType.router,
        ip="10.1.0.1",
        # Edge router peers with upstream ISPs via BGP.
        # This is the MOST CRITICAL device for PCI-DSS because it faces
        # untrusted (external) networks. Req 1.3.1 and 1.4.1 apply heavily.
    ),
    Device(
        id="sw-dist-01",
        name="DIST-SW-01",
        device_type=DeviceType.switch,
        ip="10.2.0.1",
        # Distribution switches enforce policy: VLAN segmentation, QoS,
        # and access control between the access and core tiers.
        # PCI-DSS cares about VLAN segmentation isolating the CDE.
    ),
    Device(
        id="sw-access-01",
        name="ACCESS-SW-01",
        device_type=DeviceType.switch,
        ip="10.2.1.1",
        # Access switches connect end devices (servers, POS terminals).
        # Often the WEAKEST link in compliance — many orgs neglect them.
        # PCI-DSS Req 1.2.1 requires access control on every port.
    ),
    Device(
        id="fw-ext-01",
        name="FW-EXTERNAL-01",
        device_type=DeviceType.firewall,
        ip="10.3.0.1",
        # The perimeter firewall. PCI-DSS Req 1.4.1 mandates a firewall
        # between any untrusted network and the CDE. This device is the
        # primary enforcement point for inbound/outbound traffic policies.
    ),
]

# Quick-lookup dictionary: device_id -> Device
DEVICE_MAP: dict[str, Device] = {d.id: d for d in DEVICES}


# ---------------------------------------------------------------------------
# Link Definitions
# ---------------------------------------------------------------------------
# Links define the physical/logical connections between devices.
# These are used for topology visualization and to determine which
# connections pass through security boundaries.

LINKS: list[Link] = [
    # Core redundancy link — iBGP or OSPF adjacency between core routers
    Link(
        source="rtr-core-01",
        target="rtr-core-02",
        interface_source="GigabitEthernet0/0",
        interface_target="GigabitEthernet0/0",
    ),
    # Core-to-Edge — carries BGP routes to/from upstream ISPs
    Link(
        source="rtr-core-01",
        target="rtr-edge-01",
        interface_source="GigabitEthernet0/1",
        interface_target="GigabitEthernet0/0",
    ),
    # Core-to-Distribution — redundant paths for server traffic
    Link(
        source="rtr-core-01",
        target="sw-dist-01",
        interface_source="GigabitEthernet0/2",
        interface_target="GigabitEthernet0/0",
    ),
    Link(
        source="rtr-core-02",
        target="sw-dist-01",
        interface_source="GigabitEthernet0/1",
        interface_target="GigabitEthernet0/1",
    ),
    # Distribution-to-Access — server-facing traffic
    Link(
        source="sw-dist-01",
        target="sw-access-01",
        interface_source="GigabitEthernet0/2",
        interface_target="GigabitEthernet0/0",
    ),
    # Edge-to-Firewall — external traffic must pass through the FW
    Link(
        source="rtr-edge-01",
        target="fw-ext-01",
        interface_source="GigabitEthernet0/1",
        interface_target="GigabitEthernet0/0",
    ),
]


def get_device_summaries() -> list[DeviceSummary]:
    """Return lightweight device info (without full config text)."""
    return [
        DeviceSummary(
            id=d.id,
            name=d.name,
            device_type=d.device_type,
            ip=d.ip,
            location=d.location,
            config_lines=len(d.config_text.strip().splitlines()) if d.config_text else 0,
        )
        for d in DEVICES
    ]
