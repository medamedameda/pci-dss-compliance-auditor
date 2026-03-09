"""
Sample Network Device Configurations
=====================================

Realistic Cisco IOS-style running configurations for each device in the
data center topology. Each config has a deliberate MIX of compliant and
non-compliant settings to demonstrate the compliance scanner.

Config format follows Cisco IOS conventions:
  - "!" marks section separators
  - Indentation shows hierarchy (interface config, line config, etc.)
  - "no" prefix disables a feature
  - Commands are ordered: hostname, services, interfaces, routing, lines

IMPORTANT: These are SYNTHETIC configs for demonstration. Real configs would
be pulled from live devices via SSH (NAPALM/Netmiko) and would be much longer.
We include enough detail to exercise all 15 PCI-DSS compliance rules.
"""

from data.topology import DEVICES, DEVICE_MAP


# ---------------------------------------------------------------------------
# CORE-RTR-01 — Core Router (mostly compliant, 2 issues)
# ---------------------------------------------------------------------------
# Role: Primary backbone router, handles all inter-VLAN routing.
# Expected compliance: ~85% (good, but not perfect)
# Violations: No remote syslog, no NTP authentication

CORE_RTR_01_CONFIG = """!
! CORE-RTR-01 — Core Backbone Router
! Ashburn, VA Data Center — Tier 1
!
hostname CORE-RTR-01
!
! --- Service Configuration ---
! 'service password-encryption' encrypts passwords in the config file
! using a weak Type 7 cipher. Better than plaintext, but not strong.
service password-encryption
service timestamps log datetime msec
no service finger
no service pad
no ip http server
no ip http secure-server
no cdp run
!
! --- Authentication ---
! 'enable secret' uses Type 5 (MD5) or Type 9 (scrypt) hashing.
! MUCH stronger than 'enable password' which uses reversible Type 7.
enable secret 9 $9$nR2IVE06V4hkqk$x7R.kGRqvmYZLwzP.Xf5VYkBbOqZhRm3
!
! 'username ... secret' is the secure way to create local accounts.
! PCI-DSS Req 8.3.1: All users must have unique IDs.
username admin privilege 15 secret 9 $9$dF4kVLqr.8E3$Jm2L
username netops privilege 7 secret 9 $9$aB2mN5pQ.1R7$Kx8P
!
security passwords min-length 8
!
! --- SNMP Configuration ---
! SNMPv3 with authentication — compliant with PCI-DSS 2.2.1 (no defaults)
! SNMPv3 adds authentication and encryption, unlike v1/v2c which send
! community strings in cleartext over the wire.
snmp-server group MONITORING v3 priv
snmp-server user snmpmon MONITORING v3 auth sha AuthPass123 priv aes 128 PrivPass456
!
! --- Interfaces ---
interface GigabitEthernet0/0
 description Link to CORE-RTR-02
 ip address 10.0.0.1 255.255.255.252
 ip access-group CORE_INTERCONNECT in
 no shutdown
!
interface GigabitEthernet0/1
 description Link to EDGE-RTR-01
 ip address 10.0.1.1 255.255.255.252
 ip access-group EDGE_TRAFFIC in
 no shutdown
!
interface GigabitEthernet0/2
 description Link to DIST-SW-01
 ip address 10.0.2.1 255.255.255.252
 no shutdown
!
! --- Access Control Lists ---
ip access-list extended CORE_INTERCONNECT
 permit ospf any any
 permit tcp any any eq 179
 deny   ip any any log
!
ip access-list extended EDGE_TRAFFIC
 permit tcp any any established
 permit icmp any any echo-reply
 deny   ip any any log
!
! --- Routing ---
router ospf 1
 router-id 10.0.0.1
 network 10.0.0.0 0.0.0.3 area 0
 network 10.0.1.0 0.0.0.3 area 0
 network 10.0.2.0 0.0.0.3 area 0
!
! --- Logging ---
! ❌ VIOLATION: Only local logging, no remote syslog server.
! PCI-DSS 10.2.1 requires logs sent to a CENTRAL log server so they
! can't be tampered with if the device is compromised.
logging buffered 65536 informational
! Missing: logging host 10.10.10.50
!
! --- NTP ---
! ❌ VIOLATION: NTP configured but WITHOUT authentication.
! PCI-DSS 2.2.4 requires security parameters configured to prevent misuse.
! Unauthenticated NTP is vulnerable to time-spoofing attacks, which can
! make audit logs unreliable (attacker changes timestamps).
ntp server 10.10.10.10
! Missing: ntp authenticate / ntp authentication-key
!
! --- Management Access ---
line con 0
 login local
 exec-timeout 5 0
!
line vty 0 4
 login local
 transport input ssh
 access-class VTY_ACCESS in
 exec-timeout 10 0
!
ip access-list standard VTY_ACCESS
 permit 10.5.0.0 0.0.0.255
 deny any log
!
ip ssh version 2
ip ssh time-out 60
!
end
"""


# ---------------------------------------------------------------------------
# CORE-RTR-02 — Core Router (some violations)
# ---------------------------------------------------------------------------
# Role: Redundant core router.
# Expected compliance: ~70% (several issues)
# Violations: Default SNMP community, no VTY ACL

CORE_RTR_02_CONFIG = """!
! CORE-RTR-02 — Redundant Core Router
! Ashburn, VA Data Center — Tier 1
!
hostname CORE-RTR-02
!
service password-encryption
service timestamps log datetime msec
no service finger
no service pad
no ip http server
no ip http secure-server
no cdp run
!
enable secret 9 $9$mK3JWF07U5ikrl$y8S.lHSqwmZLxzQ.Yg6WXlCcOqAiSrn4
!
username admin privilege 15 secret 9 $9$eG5lWMrs.9F4$Kn3M
!
security passwords min-length 8
!
! --- SNMP Configuration ---
! ❌ VIOLATION: Using SNMPv2c with default community string "public".
! PCI-DSS 2.2.1: "Vendor-supplied defaults must be changed before
! installing a system on the network."
! The community string "public" is the #1 most common SNMP misconfiguration.
! An attacker can use it to read the ENTIRE device config remotely,
! including routing tables, interface details, and sometimes passwords.
snmp-server community public RO
snmp-server community private RW
!
interface GigabitEthernet0/0
 description Link to CORE-RTR-01
 ip address 10.0.0.2 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 description Link to DIST-SW-01
 ip address 10.0.3.1 255.255.255.252
 no shutdown
!
! --- Routing ---
router ospf 1
 router-id 10.0.0.2
 network 10.0.0.0 0.0.0.3 area 0
 network 10.0.3.0 0.0.0.3 area 0
!
! --- Logging ---
logging buffered 65536 informational
logging host 10.10.10.50
!
! --- NTP ---
ntp server 10.10.10.10
ntp authenticate
ntp authentication-key 1 md5 NtpSecretKey123
ntp trusted-key 1
!
! --- Management Access ---
line con 0
 login local
 exec-timeout 5 0
!
! ❌ VIOLATION: VTY lines have NO access-class (ACL).
! PCI-DSS 1.2.1: "Restrict inbound and outbound traffic to that which
! is necessary." Without an ACL on VTY, ANYONE on the network can
! attempt SSH login. Should be restricted to management subnet only.
line vty 0 4
 login local
 transport input ssh
 exec-timeout 10 0
! Missing: access-class VTY_ACCESS in
!
ip ssh version 2
!
end
"""


# ---------------------------------------------------------------------------
# EDGE-RTR-01 — Edge Router (critical violations — faces external networks)
# ---------------------------------------------------------------------------
# Role: BGP peering with upstream ISPs. First hop from the internet.
# Expected compliance: ~50% (this is the most concerning device)
# Violations: Telnet enabled, no inbound ACL, HTTP server on, weak password

EDGE_RTR_01_CONFIG = """!
! EDGE-RTR-01 — Edge / Border Router
! Ashburn, VA Data Center — Perimeter
!
hostname EDGE-RTR-01
!
service password-encryption
service timestamps log datetime msec
no service finger
no service pad
!
! ❌ VIOLATION: 'enable password' instead of 'enable secret'.
! PCI-DSS 8.3.6: Minimum password complexity required.
! 'enable password' uses Type 7 encryption which is trivially reversible
! (Google "cisco type 7 decoder"). 'enable secret' uses strong hashing.
enable password 7 08354942071C11
!
username admin privilege 15 secret 9 $9$hI6nYPtu.0G5$Lo4N
!
! No minimum password length configured
! Missing: security passwords min-length 8
!
! --- SNMP ---
snmp-server group MONITORING v3 priv
snmp-server user snmpmon MONITORING v3 auth sha EdgeAuth456 priv aes 128 EdgePriv789
!
! ❌ VIOLATION: HTTP server is enabled — unnecessary service.
! PCI-DSS 2.2.2: "Only necessary services, protocols, daemons, and
! functions are enabled." HTTP management is insecure (unencrypted)
! and provides another attack surface. Use SSH for management.
ip http server
ip http secure-server
!
! ❌ VIOLATION: CDP (Cisco Discovery Protocol) is running globally.
! PCI-DSS 2.2.2: CDP broadcasts device info (hostname, IP, IOS version,
! platform) to all neighbors. An attacker on the network can passively
! collect this intel to map the entire topology.
cdp run
!
! --- Interfaces ---
interface GigabitEthernet0/0
 description Link to CORE-RTR-01
 ip address 10.0.1.2 255.255.255.252
 no shutdown
!
! ❌ VIOLATION: External-facing interface has NO inbound ACL.
! PCI-DSS 1.3.1: "Inbound traffic to the CDE is restricted to only
! necessary communications." Without an ACL, ALL traffic from the
! internet can reach internal networks. This is a CRITICAL finding.
interface GigabitEthernet0/1
 description UPSTREAM-ISP-01 (EXTERNAL - UNTRUSTED)
 ip address 203.0.113.2 255.255.255.252
 no shutdown
! Missing: ip access-group INBOUND_FILTER in
!
interface GigabitEthernet0/2
 description Link to FW-EXTERNAL-01
 ip address 10.1.1.1 255.255.255.252
 no shutdown
!
! --- Routing ---
! BGP with MD5 authentication — this IS compliant (Req 4.2.1).
! MD5 auth prevents unauthorized BGP peers from injecting false routes.
! In a payment network, route hijacking could redirect transactions.
router bgp 65001
 neighbor 203.0.113.1 remote-as 65000
 neighbor 203.0.113.1 password 7 0822455D0A16544541
 neighbor 203.0.113.1 description UPSTREAM-ISP-01
 network 10.0.0.0 mask 255.255.0.0
!
router ospf 1
 router-id 10.1.0.1
 network 10.0.1.0 0.0.0.3 area 0
 network 10.1.1.0 0.0.0.3 area 0
!
! --- Logging ---
logging buffered 32768 informational
logging host 10.10.10.50
!
! --- NTP ---
ntp server 10.10.10.10
ntp authenticate
ntp authentication-key 1 md5 NtpKey789
ntp trusted-key 1
!
! --- Management Access ---
line con 0
 login local
 exec-timeout 5 0
!
! ❌ VIOLATION: Telnet is enabled alongside SSH.
! PCI-DSS 2.2.7: "All non-console administrative access is encrypted
! using strong cryptography." Telnet sends credentials in CLEARTEXT.
! An attacker with a packet sniffer can capture admin passwords.
line vty 0 4
 login local
 transport input telnet ssh
 access-class VTY_ACCESS in
 exec-timeout 10 0
!
ip access-list standard VTY_ACCESS
 permit 10.5.0.0 0.0.0.255
 deny any log
!
ip ssh version 2
!
end
"""


# ---------------------------------------------------------------------------
# DIST-SW-01 — Distribution Switch (moderate violations)
# ---------------------------------------------------------------------------
# Role: Policy enforcement, VLAN routing, QoS between access and core.
# Expected compliance: ~65%
# Violations: VLAN 1 active, no 802.1X, no password complexity

DIST_SW_01_CONFIG = """!
! DIST-SW-01 — Distribution Layer Switch
! Ashburn, VA Data Center — Tier 2
!
hostname DIST-SW-01
!
service password-encryption
service timestamps log datetime msec
no service finger
no service pad
no ip http server
no ip http secure-server
no cdp run
!
enable secret 9 $9$pL8qZRwv.2H6$Mn5O
!
username admin privilege 15 secret 9 $9$rN0sXTyx.4J8$Op7Q
!
! ❌ VIOLATION: No minimum password length configured.
! PCI-DSS 8.3.6: "If passwords/passphrases are used as authentication
! factors, they are set with sufficient complexity." Cisco recommends
! at minimum: security passwords min-length 8
! Missing: security passwords min-length 8
!
! --- SNMP ---
snmp-server group MONITORING v3 priv
snmp-server user snmpmon MONITORING v3 auth sha DistAuth123 priv aes 128 DistPriv456
!
! --- VLANs ---
! ❌ VIOLATION: VLAN 1 is still active with an IP address.
! PCI-DSS 2.2.1: "Vendor-supplied defaults must be changed."
! VLAN 1 is the default VLAN on ALL Cisco switches. Leaving it active
! is a security risk because:
!   1. All ports are in VLAN 1 by default — new devices auto-join
!   2. CDP, VTP, and STP BPDUs use VLAN 1 by default
!   3. It's the first VLAN an attacker targets
! Best practice: Assign a dedicated management VLAN and disable VLAN 1.
interface Vlan1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
!
interface Vlan100
 description CDE-Servers
 ip address 10.100.0.1 255.255.255.0
 no shutdown
!
interface Vlan200
 description Management
 ip address 10.200.0.1 255.255.255.0
 no shutdown
!
! --- Interfaces ---
interface GigabitEthernet0/0
 description Link to CORE-RTR-01
 switchport mode trunk
 switchport trunk allowed vlan 1,100,200
 no shutdown
!
interface GigabitEthernet0/1
 description Link to CORE-RTR-02
 switchport mode trunk
 switchport trunk allowed vlan 1,100,200
 no shutdown
!
interface GigabitEthernet0/2
 description Link to ACCESS-SW-01
 switchport mode trunk
 switchport trunk allowed vlan 1,100,200
 no shutdown
!
! --- Port Security ---
! ✅ STP root guard — prevents rogue switches from becoming root bridge
! This is a good security practice, not a PCI-DSS requirement per se,
! but it protects the spanning tree topology from manipulation.
spanning-tree guard root
!
! ❌ VIOLATION: No 802.1X authentication on access-facing ports.
! PCI-DSS 1.2.1: Control who/what can connect to the network.
! 802.1X (dot1x) requires devices to authenticate before getting
! network access. Without it, anyone can plug into a port and join.
! Missing on trunk ports to access layer:
! dot1x system-auth-control
! interface Gi0/2
!   dot1x port-control auto
!
! --- Routing ---
ip routing
!
router ospf 1
 router-id 10.2.0.1
 network 10.0.2.0 0.0.0.3 area 0
 network 10.0.3.0 0.0.0.3 area 0
 network 10.2.0.0 0.0.0.255 area 0
 network 10.100.0.0 0.0.0.255 area 0
!
! --- Logging ---
logging buffered 65536 informational
logging host 10.10.10.50
!
! --- NTP ---
ntp server 10.10.10.10
ntp authenticate
ntp authentication-key 1 md5 NtpDistKey456
ntp trusted-key 1
!
! --- Management Access ---
line con 0
 login local
 exec-timeout 5 0
!
line vty 0 4
 login local
 transport input ssh
 access-class VTY_ACCESS in
 exec-timeout 10 0
!
ip access-list standard VTY_ACCESS
 permit 10.5.0.0 0.0.0.255
 deny any log
!
ip ssh version 2
!
end
"""


# ---------------------------------------------------------------------------
# ACCESS-SW-01 — Access Switch (WORST compliance — many violations)
# ---------------------------------------------------------------------------
# Role: Server-facing switch. Connects payment processing servers.
# Expected compliance: ~35% (deliberately terrible for demo contrast)
# Violations: Telnet only, default SNMP, no port security, no logging, CDP on

ACCESS_SW_01_CONFIG = """!
! ACCESS-SW-01 — Access Layer Switch
! Ashburn, VA Data Center — Tier 3
!
hostname ACCESS-SW-01
!
service password-encryption
service timestamps log datetime msec
!
! ❌ VIOLATION: Using 'enable password' instead of 'enable secret'.
! And the password is short/weak. Double violation of 8.3.1 and 8.3.6.
enable password cisco123
!
! ❌ VIOLATION: Single shared account, not unique user IDs.
! PCI-DSS 8.2.1: "All users are assigned a unique ID before access."
! Shared accounts make it impossible to trace who did what in audit logs.
username admin privilege 15 password cisco123
!
! --- SNMP ---
! ❌ VIOLATION: Default SNMP community strings still configured.
! PCI-DSS 2.2.1: Vendor defaults must be changed.
! "private" is the default read-write community on Cisco devices.
! An attacker with RW access can MODIFY the device config remotely,
! including adding backdoor accounts or disabling security features.
snmp-server community public RO
snmp-server community private RW
!
! ❌ VIOLATION: CDP enabled globally — leaks device information.
! PCI-DSS 2.2.2: Only necessary services enabled.
cdp run
!
! ❌ VIOLATION: ip http server enabled — unnecessary service.
ip http server
!
! --- Interfaces ---
! ❌ VIOLATION: No port security on access ports.
! PCI-DSS 1.2.1: "Restrict inbound/outbound traffic to that which
! is necessary." Without port security, an attacker can:
!   - Connect a rogue device to an open port
!   - Perform MAC flooding to overflow the CAM table
!   - Launch MITM attacks via ARP poisoning
interface GigabitEthernet0/0
 description Link to DIST-SW-01
 switchport mode trunk
 no shutdown
!
interface GigabitEthernet0/1
 description Payment-Server-01
 switchport mode access
 switchport access vlan 100
 no shutdown
! Missing: switchport port-security / switchport port-security maximum 1
!
interface GigabitEthernet0/2
 description Payment-Server-02
 switchport mode access
 switchport access vlan 100
 no shutdown
!
interface GigabitEthernet0/3
 description Management-Workstation
 switchport mode access
 switchport access vlan 200
 no shutdown
!
! ❌ VIOLATION: VLAN 1 active with an IP address.
interface Vlan1
 ip address 10.2.1.1 255.255.255.0
 no shutdown
!
! ✅ COMPLIANT: DHCP snooping is enabled — prevents rogue DHCP servers.
! This is a good Layer 2 security control.
ip dhcp snooping
ip dhcp snooping vlan 100,200
!
! --- Logging ---
! ❌ VIOLATION: NO logging configured at all.
! PCI-DSS 10.2.1: "Audit logs are enabled and active for all system
! components." Without logging, there's no audit trail of who accessed
! the device, what changes were made, or when security events occurred.
! Missing: logging buffered / logging host
!
! --- NTP ---
! No NTP configured — timestamps will be unreliable
ntp server 10.10.10.10
!
! --- Management Access ---
line con 0
 login local
 exec-timeout 5 0
!
! ❌ VIOLATION: Only Telnet enabled, SSH not configured.
! PCI-DSS 2.2.7: "All non-console administrative access is encrypted."
! Telnet transmits EVERYTHING in cleartext — including passwords.
! A simple packet capture (Wireshark) reveals admin credentials.
line vty 0 4
 login local
 transport input telnet
 exec-timeout 10 0
! Missing: transport input ssh / ip ssh version 2
!
end
"""


# ---------------------------------------------------------------------------
# FW-EXTERNAL-01 — Perimeter Firewall (good compliance, minor issues)
# ---------------------------------------------------------------------------
# Role: Primary security boundary between external and internal networks.
# Expected compliance: ~85% (well-configured, 2 minor issues)
# Violations: No log rate limiting, ICMP allowed inbound

FW_EXT_01_CONFIG = """!
! FW-EXTERNAL-01 — Perimeter Firewall
! Ashburn, VA Data Center — Security Zone
!
hostname FW-EXTERNAL-01
!
service password-encryption
service timestamps log datetime msec
no service finger
no service pad
no ip http server
no ip http secure-server
no cdp run
!
enable secret 9 $9$tN2vBDzx.6L0$Qr9S
!
username fwadmin privilege 15 secret 9 $9$uO3wCEAy.7M1$Rs0T
username secops privilege 7 secret 9 $9$vP4xDFBz.8N2$St1U
!
security passwords min-length 12
!
! --- SNMP ---
snmp-server group MONITORING v3 priv
snmp-server user snmpmon MONITORING v3 auth sha FwAuth789 priv aes 128 FwPriv012
!
! --- Interfaces ---
interface GigabitEthernet0/0
 description Link to EDGE-RTR-01 (UNTRUSTED side)
 ip address 10.1.1.2 255.255.255.252
 ip access-group INBOUND_STRICT in
 no shutdown
!
interface GigabitEthernet0/1
 description Link to INTERNAL (TRUSTED side)
 ip address 10.3.0.1 255.255.255.252
 ip access-group OUTBOUND_FILTER out
 no shutdown
!
! --- Firewall ACLs ---
! ✅ COMPLIANT: Strict inbound filtering — only necessary ports.
! PCI-DSS 1.3.1: Restrict inbound traffic to CDE to necessary comms only.
ip access-list extended INBOUND_STRICT
 ! Allow HTTPS (payment API endpoints)
 permit tcp any 10.100.0.0 0.0.0.255 eq 443
 ! Allow HTTP redirect (will 301 to HTTPS)
 permit tcp any 10.100.0.0 0.0.0.255 eq 80
 ! ❌ VIOLATION: ICMP allowed inbound from ANY source.
 ! PCI-DSS 1.2.5: All services/protocols must be documented and justified.
 ! ICMP can be used for network reconnaissance (ping sweep), tunnel data
 ! (ICMP tunneling), and DoS attacks (ping flood, Smurf attack).
 ! Should be restricted to specific monitoring hosts only.
 permit icmp any any
 ! Allow established return traffic
 permit tcp any any established
 ! Deny everything else
 deny ip any any log
!
ip access-list extended OUTBOUND_FILTER
 permit tcp 10.100.0.0 0.0.0.255 any eq 443
 permit tcp 10.100.0.0 0.0.0.255 any eq 53
 permit udp 10.100.0.0 0.0.0.255 any eq 53
 deny ip any any log
!
! --- Stateful Inspection ---
! ✅ COMPLIANT: Stateful packet inspection is enabled.
! PCI-DSS 1.4.1: NSCs must be implemented between trusted and untrusted.
! Stateful inspection tracks TCP connection state and only allows
! packets that belong to established, legitimate connections.
ip inspect name FIREWALL_POLICY tcp
ip inspect name FIREWALL_POLICY udp
ip inspect name FIREWALL_POLICY icmp
!
interface GigabitEthernet0/0
 ip inspect FIREWALL_POLICY in
!
! --- IDS/IPS ---
! ✅ COMPLIANT: Intrusion detection signatures active.
! PCI-DSS 11.5.1: Deploy intrusion-detection and/or prevention techniques.
ip ips signature-category
 category all
  retired false
!
ip ips name IPS_POLICY
!
interface GigabitEthernet0/0
 ip ips IPS_POLICY in
!
! --- Logging ---
logging buffered 131072 informational
logging host 10.10.10.50
logging host 10.10.10.51
! ❌ VIOLATION: No logging rate-limit configured.
! PCI-DSS 10.3.3: Logs must be protected from unauthorized modification.
! Without rate limiting, an attacker can flood logs to:
!   1. Cause log buffer overflow, losing earlier entries
!   2. Hide their real attack among thousands of noise entries
!   3. Exhaust storage on the syslog server
! Missing: logging rate-limit console 10
!
! --- NTP ---
ntp server 10.10.10.10
ntp authenticate
ntp authentication-key 1 md5 NtpFwKey012
ntp trusted-key 1
!
! --- Management Access ---
line con 0
 login local
 exec-timeout 3 0
!
line vty 0 4
 login local
 transport input ssh
 access-class VTY_ACCESS in
 exec-timeout 5 0
!
ip access-list standard VTY_ACCESS
 permit 10.5.0.0 0.0.0.255
 deny any log
!
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
!
end
"""


# ---------------------------------------------------------------------------
# Config Assignment — Map configs to devices
# ---------------------------------------------------------------------------

DEVICE_CONFIGS: dict[str, str] = {
    "rtr-core-01": CORE_RTR_01_CONFIG,
    "rtr-core-02": CORE_RTR_02_CONFIG,
    "rtr-edge-01": EDGE_RTR_01_CONFIG,
    "sw-dist-01": DIST_SW_01_CONFIG,
    "sw-access-01": ACCESS_SW_01_CONFIG,
    "fw-ext-01": FW_EXT_01_CONFIG,
}


def load_configs() -> None:
    """
    Attach configuration text to each device in the topology.
    Call this at application startup to populate Device.config_text fields.
    """
    for device_id, config_text in DEVICE_CONFIGS.items():
        if device_id in DEVICE_MAP:
            DEVICE_MAP[device_id].config_text = config_text.strip()
