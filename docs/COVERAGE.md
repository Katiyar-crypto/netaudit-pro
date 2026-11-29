# NetAudit Pro 2.5.0: coverage statement

What each platform is assessed for, generated from the engine's own check catalogues. A check that does not apply to a device (feature not configured) is reported as Not applicable; one marked *partial* reports Manual review instead of Pass when it finds nothing, because the configuration alone cannot prove compliance.

| Platform | Checks | Partial | Vulnerability matching | Built-in DISA STIG checks |
|---|---|---|---|---|
| Cisco IOS | 87 | 0 | IOS (exact release) and IOS XE (exact build and ranges; a release train alone as potentially affected) | 42 NDM + 14 RTR rules |
| Fortinet FortiGate | 20 | 3 | FortiOS (exact and ranges) | none yet |
| Cisco ASA | 32 | 2 | exact build; NVD ranges as potentially affected | none yet |
| Cisco NX-OS | 25 | 1 | exact release (dotted or bracketed); NVD ranges and whole-train listings as potentially affected | none yet |
| Juniper Junos | 22 | 2 | exact release and ranges (R / S releases ordered) | none yet |
| Palo Alto PAN-OS | 23 | 3 | exact release and ranges, when 'show system info' (sw-version with hotfix) is in the file | none yet |
| Arista EOS | 15 | 0 | exact release and ranges | none yet |

## Input to collect per platform

- **Cisco IOS**: show running-config / startup-config backup or terminal log; add 'show version' (and 'show inventory') for the exact build, model and serial.
- **Fortinet FortiGate**: full configuration backup (System > Configuration > Backup).
- **Cisco ASA**: show running-config (and 'show version' for the exact release, model and serial).
- **Cisco NX-OS**: show running-config (and 'show version' for the exact release, model and serial).
- **Juniper Junos**: show configuration | display set  (or 'show configuration'), plus 'show version' for the exact release.
- **Palo Alto PAN-OS**: running-config.xml (Device > Setup > Operations > Export) or 'show config running', plus 'show system info' for the exact version.
- **Arista EOS**: show running-config (and 'show version' for the exact release, model and serial).

## Not covered

Configuration-only assessment cannot see runtime state (sessions, routing tables, hit counts), hardware or licence status, or settings held in management systems. Per platform:

- **Cisco IOS**: Wireless controller features, SD-WAN (vManage-managed) configuration, IOS XR.
- **Fortinet FortiGate**: Security-profile content (IPS/AV/web filter settings), SD-WAN rules, FortiManager-managed policy packages.
- **Cisco ASA**: Firepower (FTD/FMC) policy, AnyConnect profile content, object-group expansion inside ACLs, rule shadowing.
- **Cisco NX-OS**: vPC/VXLAN/EVPN design checks, CoPP policy tuning, per-VDC differences.
- **Juniper Junos**: Firewall-filter term analysis, routing-instance specifics, Junos OS Evolved differences, apply-groups inheritance.
- **Palo Alto PAN-OS**: Panorama device-group inheritance (only rules present in the exported file are seen), NAT, decryption and profile content, rule shadowing.
- **Arista EOS**: CloudVision-managed settings, MLAG/EVPN design checks, control-plane ACL content.

## CIS Benchmarks

Each device is evaluated against the CIS Benchmark for its platform and release. NetAudit ships only recommendation numbers and profile levels; titles are read from the user's own copy of the benchmark PDF (Coverage and compliance > CIS Benchmark > Import). *Decided from the configuration* counts recommendations NetAudit can return Pass, Fail or Not applicable for; the rest are always Manual review. Some checks still return Manual review when the configuration does not show the setting (for example SNMPv3 users or RSA key sizes on Cisco).

| Benchmark | Version | Applies to | Recommendations (L1 / L2) | CIS automated / manual | Decided from the configuration |
|---|---|---|---|---|---|
| CIS Cisco IOS XE 17.x Benchmark | 2.2.2 | IOS XE 17.x (and unknown IOS XE releases) | 84 (75 / 9) | 51 / 33 | 82 |
| CIS Cisco IOS XE 16.x Benchmark | 2.2.0 | IOS XE 16.x | 85 (55 / 30) | 60 / 25 | 83 |
| CIS Cisco ASA 9.x Firewall Benchmark | 1.1.0 | ASA 9.x | 78 (65 / 13) | 73 / 5 | 71 |
| CIS Cisco NX-OS Benchmark | 1.2.1 | NX-OS | 62 (41 / 21) | 24 / 38 | 58 |
| CIS Juniper OS Benchmark | 2.1.0 | Junos | 178 (119 / 59) | 148 / 30 | 153 |
| CIS Palo Alto Firewall 11 Benchmark | 1.2.1 | PAN-OS 11 (and unknown releases) | 79 (69 / 10) | 62 / 17 | 51 |
| CIS Palo Alto Firewall 10 Benchmark | 1.3.0 | PAN-OS 10 | 78 (71 / 7) | 66 / 12 | 51 |
| CIS Arista EOS Benchmark | 1.0.0 | EOS | 33 (25 / 8) | 0 / 33 | 33 |
| CIS FortiGate 7.4.x Benchmark | 1.0.1 | FortiOS 7.4 and later (and unknown releases) | 64 (39 / 25) | 48 / 16 | 55 |
| CIS FortiGate 7.0.x Benchmark | 1.4.1 | FortiOS before 7.4 | 56 (34 / 22) | 27 / 29 | 47 |

## Cisco IOS

87 checks by domain: Network Filtering 16, Authentication 15, Administration 12, SNMP 9, Layer 2 7, Routing 6, Logging 5, Time 4, System 3, IPv4 3, Banner 2, Network Discovery 2, Interfaces 2, Management Access 1.

| Check | Title | Domain | Evaluation |
|---|---|---|---|
| CISCO-001 | Telnet disabled on VTY | Administration | automated |
| CISCO-002 | Clear-text HTTP management disabled | Administration | automated |
| CISCO-003 | Avoid SNMPv1/v2c community strings | SNMP | automated |
| CISCO-004 | Service password-encryption enabled | Authentication | automated |
| CISCO-005 | Authorized-use banner configured | Banner | automated |
| CISCO-006 | Remote logging destination configured | Logging | automated |
| CISCO-007 | NTP server configured | Time | automated |
| CISCO-008 | CDP disabled globally | Network Discovery | automated |
| CISCO-009 | Broad permit-any entries reviewed | Network Filtering | automated |
| CISCO-010 | VTY inbound access restricted | Administration | automated |
| CISCO-011 | Duplicate ACL entries reviewed | Network Filtering | automated |
| CISCO-012 | Potential ACL shadowing reviewed | Network Filtering | automated |
| CISCO-013 | Unreferenced ACLs reviewed | Network Filtering | automated |
| CISCO-014 | ACL references and bindings resolved | Network Filtering | automated |
| CISCO-015 | AAA new-model configured | Authentication | automated |
| CISCO-016 | AAA login authentication method identified | Authentication | automated |
| CISCO-017 | Privileged secret configured | Authentication | automated |
| CISCO-018 | Legacy enable password removed | Authentication | automated |
| CISCO-019 | OSPF authentication on every participating interface | Routing | automated |
| CISCO-020 | BGP authentication on every active peer | Routing | automated |
| CISCO-021 | EIGRP authentication on every participating interface | Routing | automated |
| CISCO-022 | IP source routing disabled | System | automated |
| CISCO-023 | Legacy small-server and Finger services disabled | System | automated |
| CISCO-024 | BOOTP server disabled | System | automated |
| CISCO-025 | SSH protocol v2 enforced | Administration | automated |
| CISCO-026 | SSH timeout and retry limits hardened | Administration | automated |
| CISCO-027 | HTTPS management source restricted | Administration | automated |
| CISCO-028 | VTY idle timeout enabled and at most 10 minutes | Administration | automated |
| CISCO-029 | Console/AUX idle timeout enabled and at most 10 minutes | Administration | automated |
| CISCO-030 | VTY does not rely on shared line password | Administration | automated |
| CISCO-031 | Local account uses secret rather than password | Authentication | automated |
| CISCO-032 | Modern secret hash type used | Authentication | automated |
| CISCO-033 | SNMP read-write community removed | SNMP | automated |
| CISCO-034 | SNMP community source ACL identified | SNMP | automated |
| CISCO-035 | SNMPv3 privacy level used | SNMP | automated |
| CISCO-036 | SNMP view follows least privilege | SNMP | automated |
| CISCO-037 | NTP authentication enabled | Time | automated |
| CISCO-038 | NTP access restrictions reviewed | Time | automated |
| CISCO-039 | Logging timestamps include date/time | Logging | automated |
| CISCO-040 | Console logging not set to debugging | Logging | automated |
| CISCO-041 | Logging not explicitly disabled | Logging | automated |
| CISCO-042 | Proxy ARP disabled on interfaces | IPv4 | automated |
| CISCO-043 | ICMP redirects disabled on interfaces | IPv4 | automated |
| CISCO-044 | Directed broadcasts disabled on interfaces | IPv4 | automated |
| CISCO-045 | Trunk native VLAN not default VLAN 1 | Layer 2 | automated |
| CISCO-046 | Trunk allowed VLANs restricted | Layer 2 | automated |
| CISCO-047 | DTP negotiation disabled | Layer 2 | automated |
| CISCO-048 | LLDP exposure reviewed | Network Discovery | automated |
| CISCO-049 | BPDU Guard configured with PortFast | Layer 2 | automated |
| CISCO-050 | Legacy VTP version avoided | Layer 2 | automated |
| CISCO-051 | DHCP snooping assessed on access switches | Layer 2 | automated |
| CISCO-052 | Dynamic ARP Inspection assessed with DHCP snooping | Layer 2 | automated |
| CISCO-053 | Login failure throttling configured | Authentication | automated |
| CISCO-054 | AAA EXEC authorization identified | Authentication | automated |
| CISCO-055 | VTY transport is explicitly restricted to SSH | Administration | automated |
| CISCO-056 | VTY login authentication method is explicit | Authentication | automated |
| CISCO-057 | SNMPv3 noAuthNoPriv groups avoided | SNMP | automated |
| CISCO-058 | Interface ACLs do not permit all traffic | Network Filtering | automated |
| CISCO-059 | Interface ACL permits are not open to any source | Network Filtering | automated |
| CISCO-060 | Interface ACL permits are not open to any destination | Network Filtering | automated |
| CISCO-061 | Interface ACL permits are protocol and port specific | Network Filtering | automated |
| CISCO-062 | Administrative services restricted by interface ACLs | Network Filtering | automated |
| CISCO-063 | Clear-text services not permitted by interface ACLs | Network Filtering | automated |
| CISCO-064 | Sensitive services restricted by interface ACLs | Network Filtering | automated |
| CISCO-065 | Interface ACL entries log matches | Network Filtering | automated |
| CISCO-066 | Interface ACLs end with an explicit logged deny | Network Filtering | automated |
| CISCO-067 | ACL wildcard masks are contiguous | Network Filtering | automated |
| CISCO-068 | Management ACLs limited to small address ranges | Administration | automated |
| CISCO-069 | Routed interfaces have inbound filtering | Interfaces | automated |
| CISCO-070 | NTP control queries not permitted | Time | automated |
| CISCO-071 | VTY outbound sessions restricted | Administration | automated |
| CISCO-072 | Local accounts lock after failed logins | Authentication | automated |
| CISCO-073 | Password policy applied to local accounts | Authentication | automated |
| CISCO-074 | Routing, AAA and NTP keys are strong | Authentication | automated |
| CISCO-075 | Shared secrets not stored as type 7 or clear text | Authentication | automated |
| CISCO-076 | SNMP communities restricted to a view | SNMP | automated |
| CISCO-077 | SNMP TFTP server list with read-write access | SNMP | automated |
| CISCO-078 | SNMP community strings are strong | SNMP | automated |
| CISCO-079 | Post-login (exec) banner configured | Banner | automated |
| CISCO-080 | Unused interfaces shut down | Interfaces | automated |
| CISCO-081 | Routing authentication configuration consistent | Routing | automated |
| CISCO-082 | Route filters reference defined ACLs | Routing | automated |
| CISCO-083 | Defined route-maps are in use | Routing | automated |
| CISCO-084 | Legacy diagnostic services not permitted | Network Filtering | automated |
| CISCO-085 | Configuration changes logged (archive log config) | Logging | automated |
| CISCO-086 | TCP keepalives enabled for management sessions | Management Access | automated |
| CISCO-087 | No well-known default password stored as type 0 or type 7 | Authentication | automated |

## Fortinet FortiGate

20 checks by domain: Firewall Policy 9, Objects 3, Logging 2, Authentication 2, Administration 1, SNMP 1, Time 1, Management 1.

| Check | Title | Domain | Evaluation |
|---|---|---|---|
| FGT-001 | HTTP/Telnet administrative access disabled on interfaces | Administration | automated |
| FGT-002 | SNMPv1/v2c communities avoided | SNMP | automated |
| FGT-003 | Accept policies avoid broad all/all scope | Firewall Policy | automated |
| FGT-004 | Central log destination enabled | Logging | automated |
| FGT-005 | NTP synchronisation enabled | Time | partial |
| FGT-006 | Accept policies carry a business description | Firewall Policy | automated |
| FGT-007 | Traffic logging enabled on accept policies | Logging | automated |
| FGT-008 | No always-on accept policy for all services | Firewall Policy | automated |
| FGT-009 | No duplicate firewall policies | Firewall Policy | automated |
| FGT-010 | Shadowed firewall policies reviewed | Firewall Policy | partial |
| FGT-011 | Unreferenced objects reviewed | Objects | partial |
| FGT-012 | Object-group members resolve | Objects | automated |
| FGT-013 | No circular object-group membership | Objects | automated |
| FGT-014 | No policy hidden by an earlier policy with the opposite action (address and port ranges) | Firewall Policy | automated |
| FGT-015 | No redundant policies (address and port ranges) | Firewall Policy | automated |
| FGT-016 | No clear-text or administrative services open to any source | Firewall Policy | automated |
| FGT-017 | Administrator password policy enabled | Authentication | automated |
| FGT-018 | Pre-login banner enabled | Management | automated |
| FGT-019 | Administrator lockout of at least 900 seconds after 3 failures | Authentication | automated |
| FGT-020 | No overlapping policies with opposite actions left to rule order (correlation) | Firewall Policy | automated |

## Cisco ASA

32 checks by domain: Management Access 5, Firewall Policy 5, Threat Protection 4, Authentication 3, Cryptography 3, SNMP 2, Logging 2, Time 2, Administration 2, Access Control 1, High Availability 1, Object Hygiene 1, Data Plane 1.

| Check | Title | Domain | Severity | Evaluation |
|---|---|---|---|---|
| ASA-001 | Telnet management access permitted | Management Access | High | automated |
| ASA-002 | SSH or ASDM management allowed from any address | Management Access | High | automated |
| ASA-003 | Management access enabled on a security-level 0 interface | Management Access | Medium | automated |
| ASA-004 | SSH version 1 allowed | Management Access | High | automated |
| ASA-005 | SNMPv1/v2c community strings configured | SNMP | Medium | automated |
| ASA-006 | SNMPv3 group without authentication | SNMP | Medium | automated |
| ASA-007 | Logging disabled | Logging | High | automated |
| ASA-008 | No remote syslog server | Logging | Medium | automated |
| ASA-009 | No NTP server configured | Time | Low | automated |
| ASA-010 | NTP sources not authenticated | Time | Low | automated |
| ASA-011 | Administrator logins not using a central AAA server | Authentication | Medium | automated |
| ASA-012 | No enable password | Authentication | High | automated |
| ASA-013 | Weak or missing password policy | Authentication | Low | automated |
| ASA-014 | No login banner | Administration | Low | automated |
| ASA-015 | Management session idle timeout too long | Administration | Medium | automated |
| ASA-016 | Access list permits any IP traffic between any hosts | Access Control | High | automated |
| ASA-017 | Weak SSL/TLS versions or ciphers for ASDM and VPN | Cryptography | Medium | automated |
| ASA-018 | Weak IKE or IPsec algorithms | Cryptography | Medium | automated |
| ASA-019 | Basic threat detection disabled | Threat Protection | Low | automated |
| ASA-020 | No anti-spoofing on internet-facing interfaces | Threat Protection | Low | partial |
| ASA-021 | Failover traffic not encrypted | High Availability | Medium | automated |
| ASA-022 | ICMP to the firewall allowed from any address on an internet-facing interface | Threat Protection | Low | automated |
| ASA-023 | Stored keys not encrypted with a master passphrase | Cryptography | Medium | automated |
| ASA-024 | Access-list entries never applied: covered by an earlier entry with the opposite action | Firewall Policy | Medium | automated |
| ASA-025 | Redundant access-list entries | Firewall Policy | Low | automated |
| ASA-026 | Clear-text or administrative services permitted from any source | Firewall Policy | Medium | automated |
| ASA-027 | Network or service objects not referenced | Object Hygiene | Informational | partial |
| ASA-028 | No console idle timeout | Management Access | Low | automated |
| ASA-029 | Proxy ARP enabled on internet-facing interfaces | Data Plane | Low | automated |
| ASA-030 | Scanning-threat detection not enabled | Threat Protection | Low | automated |
| ASA-031 | Access rule permits traffic to any destination | Firewall Policy | Medium | automated |
| ASA-032 | Access-list entries overlap with opposite actions (correlation) | Firewall Policy | Low | automated |

## Cisco NX-OS

25 checks by domain: Authentication 5, Management Access 4, SNMP 2, Time 2, Administration 2, Routing 2, Network Services 2, Layer 2 Security 2, Logging 1, Cryptography 1, Access Control 1, Data Plane 1.

| Check | Title | Domain | Severity | Evaluation |
|---|---|---|---|---|
| NXOS-001 | Telnet server enabled | Management Access | High | automated |
| NXOS-002 | Management lines not restricted by an ACL | Management Access | High | automated |
| NXOS-003 | SNMP community strings configured | SNMP | Medium | automated |
| NXOS-004 | SNMPv3 user without privacy or with MD5 | SNMP | Medium | automated |
| NXOS-005 | No remote syslog server | Logging | Medium | automated |
| NXOS-006 | No NTP server configured | Time | Low | automated |
| NXOS-007 | NTP sources not authenticated | Time | Low | automated |
| NXOS-008 | No login banner | Administration | Low | automated |
| NXOS-009 | Management session idle timeout missing or too long | Administration | Medium | automated |
| NXOS-010 | Administrator logins not using a central AAA server | Authentication | Medium | automated |
| NXOS-011 | Password strength checking disabled | Authentication | Medium | automated |
| NXOS-012 | Local account with a clear-text password | Authentication | High | automated |
| NXOS-013 | NX-API reachable over HTTP | Management Access | Medium | automated |
| NXOS-014 | SSH host key shorter than 2048 bits | Cryptography | Medium | automated |
| NXOS-015 | Applied ACL permits any IP traffic | Access Control | High | automated |
| NXOS-016 | BGP neighbor without authentication | Routing | Medium | automated |
| NXOS-017 | OSPF without authentication | Routing | Medium | partial |
| NXOS-018 | Bash shell feature enabled | Management Access | Medium | automated |
| NXOS-019 | IP directed broadcast enabled | Data Plane | Medium | automated |
| NXOS-020 | Local account with no password and no SSH key | Authentication | Low | automated |
| NXOS-021 | Local password stored as MD5-crypt | Authentication | Medium | automated |
| NXOS-022 | CDP enabled | Network Services | Low | automated |
| NXOS-023 | Trunk carries all VLANs | Layer 2 Security | Low | automated |
| NXOS-024 | Access or edge port without BPDU guard | Layer 2 Security | Low | automated |
| NXOS-025 | IP source routing not disabled | Network Services | Low | automated |

## Juniper Junos

22 checks by domain: Management Access 7, Administration 3, Authentication 3, Time 2, Firewall Policy 2, Routing 2, SNMP 1, Logging 1, Data Plane 1.

| Check | Title | Domain | Severity | Evaluation |
|---|---|---|---|---|
| JUNOS-001 | Telnet service enabled | Management Access | High | automated |
| JUNOS-002 | FTP service enabled | Management Access | High | automated |
| JUNOS-003 | J-Web available over HTTP | Management Access | High | automated |
| JUNOS-004 | Clear-text XML/NETCONF management enabled | Management Access | High | automated |
| JUNOS-005 | Root login over SSH not denied | Management Access | High | automated |
| JUNOS-006 | SSH protocol version 1 allowed | Management Access | High | automated |
| JUNOS-007 | SNMP community configured | SNMP | Medium | automated |
| JUNOS-008 | No remote syslog server | Logging | Medium | automated |
| JUNOS-009 | No NTP server configured | Time | Low | automated |
| JUNOS-010 | NTP sources not authenticated | Time | Low | automated |
| JUNOS-011 | No login banner | Administration | Low | automated |
| JUNOS-012 | Accounts without an idle timeout of 10 minutes or less | Administration | Medium | automated |
| JUNOS-013 | Routing engine not protected by a loopback firewall filter | Management Access | High | partial |
| JUNOS-014 | Administrator logins not using a central AAA server | Authentication | Medium | automated |
| JUNOS-015 | Weak password hashing | Authentication | Medium | automated |
| JUNOS-016 | Password minimum length missing or under 12 | Authentication | Low | automated |
| JUNOS-017 | Security policy permits any source, destination and application | Firewall Policy | High | automated |
| JUNOS-018 | Permitted traffic not logged | Firewall Policy | Low | automated |
| JUNOS-019 | BGP without authentication | Routing | Medium | automated |
| JUNOS-020 | OSPF interfaces without authentication | Routing | Medium | partial |
| JUNOS-021 | ICMP redirects not disabled | Data Plane | Low | automated |
| JUNOS-022 | Console and auxiliary ports not hardened | Administration | Low | automated |

## Palo Alto PAN-OS

23 checks by domain: Firewall Policy 7, Management Access 3, Authentication 3, Logging 2, Threat Prevention 2, Time 2, Administration 2, SNMP 1, Object Hygiene 1.

| Check | Title | Domain | Severity | Evaluation |
|---|---|---|---|---|
| PANOS-001 | Telnet or HTTP enabled on the management interface | Management Access | High | automated |
| PANOS-002 | Interface management profile allows Telnet or HTTP | Management Access | High | automated |
| PANOS-003 | Management interface access not restricted to permitted IPs | Management Access | High | automated |
| PANOS-004 | Allow rule with any source, destination, application and service | Firewall Policy | High | automated |
| PANOS-005 | Allow rule with application any | Firewall Policy | Medium | automated |
| PANOS-006 | Allow rule with service any | Firewall Policy | Low | automated |
| PANOS-007 | Allow rule without log forwarding or end-of-session logging | Logging | Low | automated |
| PANOS-008 | Allow rule without security profiles | Threat Prevention | Medium | automated |
| PANOS-009 | SNMPv2c enabled | SNMP | Medium | automated |
| PANOS-010 | No syslog server profile | Logging | Medium | partial |
| PANOS-011 | No NTP server configured | Time | Low | automated |
| PANOS-012 | NTP sources not authenticated | Time | Low | automated |
| PANOS-013 | No login banner | Administration | Low | automated |
| PANOS-014 | Management idle timeout missing or above 10 minutes | Administration | Medium | automated |
| PANOS-015 | Password complexity not enforced | Authentication | Medium | automated |
| PANOS-016 | No administrator lockout after failed logins | Authentication | Low | automated |
| PANOS-017 | Zone without a zone protection profile | Threat Prevention | Low | partial |
| PANOS-018 | Default 'admin' account present | Authentication | Medium | automated |
| PANOS-019 | Security rules never applied: covered by an earlier rule with the opposite action | Firewall Policy | Medium | automated |
| PANOS-020 | Redundant security rules | Firewall Policy | Low | automated |
| PANOS-021 | Allow rule opens clear-text or administrative services from any source | Firewall Policy | Medium | automated |
| PANOS-022 | Address or service objects not referenced | Object Hygiene | Informational | partial |
| PANOS-023 | Security rules overlap with opposite actions (correlation) | Firewall Policy | Low | automated |

## Arista EOS

15 checks by domain: Management Access 3, Authentication 3, Time 2, Administration 2, SNMP 1, Logging 1, Access Control 1, Routing 1, Cryptography 1.

| Check | Title | Domain | Severity | Evaluation |
|---|---|---|---|---|
| EOS-001 | Telnet management enabled | Management Access | High | automated |
| EOS-002 | eAPI reachable over HTTP | Management Access | High | automated |
| EOS-003 | SSH not restricted by an ACL | Management Access | High | automated |
| EOS-004 | SNMP community strings configured | SNMP | Medium | automated |
| EOS-005 | No remote syslog server | Logging | Medium | automated |
| EOS-006 | No NTP server configured | Time | Low | automated |
| EOS-007 | NTP sources not authenticated | Time | Low | automated |
| EOS-008 | No login banner | Administration | Low | automated |
| EOS-009 | Management idle timeout missing or too long | Administration | Medium | automated |
| EOS-010 | Administrator logins not using a central AAA server | Authentication | Medium | automated |
| EOS-011 | Local account without a password or with a clear-text secret | Authentication | High | automated |
| EOS-012 | Linux root account enabled | Authentication | Medium | automated |
| EOS-013 | Applied ACL permits any IP traffic | Access Control | High | automated |
| EOS-014 | BGP neighbor without authentication | Routing | Medium | automated |
| EOS-015 | Weak SSH algorithms allowed | Cryptography | Medium | automated |
