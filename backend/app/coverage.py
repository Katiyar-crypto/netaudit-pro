"""Honest, vendor-specific control coverage for offline configuration assessments.

Each audited platform has its own control catalog. A device is only ever
assessed against the catalog for its own platform; platforms without a rule
pack receive a catalog in which every control is "Not Assessed", so no report
can show a Pass for a control that was never evaluated.
"""
from __future__ import annotations
import re

from .parser import CISCO_IOS, FORTIGATE

# NetAudit-authored control inventory organized around the technical sections
# visible in the supplied Cisco IOS XE audit report. It is not a copied vendor rule set.
_IFACE_ACL = r"(?im)^\s*ip\s+access-group\s+\S+\s+(?:in|out)\b"

CATALOG = [
    # Control ID, domain, title, rule ID, implementation, applicability regex
    ("SYS-001","System","IP source routing disabled","CISCO-022","implemented",None),
    ("SYS-002","System","Legacy small-server and Finger services disabled","CISCO-023","implemented",None),
    ("SYS-003","System","BOOTP server disabled","CISCO-024","implemented",None),
    ("AUTH-001","Authentication","AAA new-model configured","CISCO-015","implemented",None),
    ("AUTH-002","Authentication","AAA login authentication method identified","CISCO-016","implemented",r"(?im)^\s*aaa\s+new-model\b"),
    ("AUTH-003","Authentication","Privileged secret configured","CISCO-017","implemented",None),
    ("AUTH-004","Authentication","Legacy enable password removed","CISCO-018","implemented",None),
    ("AUTH-005","Authentication","Local account uses secret rather than password","CISCO-031","implemented",r"(?im)^\s*username\b"),
    ("AUTH-006","Authentication","Modern secret hash type used","CISCO-032","implemented",r"(?im)^\s*(?:enable\s+secret|username\s+\S+\s+secret)\b"),
    ("AUTH-007","Authentication","Login failure throttling configured","CISCO-053","implemented",r"(?im)^\s*line\s+vty\b"),
    ("AUTH-008","Authentication","AAA EXEC authorization identified","CISCO-054","implemented",r"(?im)^\s*aaa\s+new-model\b"),
    ("ADMIN-001","Administration","Telnet disabled on VTY","CISCO-001","implemented",r"(?im)^\s*line\s+vty\b"),
    ("ADMIN-002","Administration","Clear-text HTTP management disabled","CISCO-002","implemented",None),
    ("ADMIN-003","Administration","SSH protocol v2 enforced","CISCO-025","implemented",r"(?im)^\s*(?:ip\s+ssh\b|crypto\s+key\s+generate\s+rsa|transport\s+input\s+.*\bssh\b)"),
    ("ADMIN-004","Administration","SSH timeout and retry limits hardened","CISCO-026","implemented",r"(?im)^\s*ip\s+ssh\b"),
    ("ADMIN-005","Administration","HTTPS management source restricted","CISCO-027","implemented",r"(?im)^\s*ip\s+http\s+secure-server\b"),
    ("ADMIN-006","Administration","VTY inbound access restricted","CISCO-010","implemented",r"(?im)^\s*line\s+vty\b"),
    ("ADMIN-007","Administration","VTY idle timeout enabled and at most 10 minutes","CISCO-028","implemented",r"(?im)^\s*line\s+vty\b"),
    ("ADMIN-008","Administration","Console/AUX idle timeout enabled and at most 10 minutes","CISCO-029","implemented",r"(?im)^\s*line\s+(?:con|console|aux)\b"),
    ("ADMIN-009","Administration","VTY does not rely on shared line password","CISCO-030","implemented",r"(?im)^\s*line\s+vty\b"),
    ("ADMIN-010","Administration","VTY transport is explicitly restricted to SSH","CISCO-055","implemented",r"(?im)^\s*line\s+vty\b"),
    ("AUTH-009","Authentication","VTY login authentication method is explicit","CISCO-056","implemented",r"(?im)^\s*line\s+vty\b"),
    ("AUTH-014","Authentication","Service password-encryption enabled","CISCO-004","implemented",None),
    ("AUTH-010","Authentication","Local accounts lock after failed logins","CISCO-072","implemented",r"(?im)^\s*username\b"),
    ("AUTH-011","Authentication","Password policy applied to local accounts","CISCO-073","implemented",r"(?im)^\s*username\b"),
    ("AUTH-012","Authentication","Routing, AAA and NTP keys are strong","CISCO-074","implemented",None),
    ("AUTH-013","Authentication","Shared secrets not stored as type 7 or clear text","CISCO-075","implemented",None),
    ("ADMIN-011","Administration","Management ACLs limited to small address ranges","CISCO-068","implemented",r"(?im)^\s*(?:access-class|snmp-server\s+community|ntp\s+access-group|ip\s+http\s+access-class)\b"),
    ("ADMIN-012","Administration","VTY outbound sessions restricted","CISCO-071","implemented",r"(?im)^\s*line\s+vty\b"),
    ("SNMP-001","SNMP","Avoid SNMPv1/v2c community strings","CISCO-003","implemented",None),
    ("SNMP-002","SNMP","SNMP read-write community removed","CISCO-033","implemented",r"(?im)^\s*snmp-server\s+community\b"),
    ("SNMP-003","SNMP","SNMP community source ACL identified","CISCO-034","implemented",r"(?im)^\s*snmp-server\s+community\b"),
    ("SNMP-004","SNMP","SNMPv3 privacy level used","CISCO-035","implemented",r"(?im)^\s*snmp-server\s+group\b"),
    ("SNMP-005","SNMP","SNMP view follows least privilege","CISCO-036","implemented",r"(?im)^\s*snmp-server\s+view\b"),
    ("SNMP-006","SNMP","SNMPv3 noAuthNoPriv groups avoided","CISCO-057","implemented",r"(?im)^\s*snmp-server\s+group\b"),
    ("SNMP-007","SNMP","SNMP communities restricted to a view","CISCO-076","implemented",r"(?im)^\s*snmp-server\s+community\b"),
    ("SNMP-008","SNMP","SNMP TFTP server list with read-write access","CISCO-077","implemented",r"(?im)^\s*snmp-server\s+community\s+\S+.*\brw\b"),
    ("SNMP-009","SNMP","SNMP community strings are strong","CISCO-078","implemented",r"(?im)^\s*snmp-server\s+community\b"),
    ("BANNER-001","Banner","Authorized-use banner configured","CISCO-005","implemented",None),
    ("BANNER-002","Banner","Post-login (exec) banner configured","CISCO-079","implemented",r"(?im)^\s*banner\b"),
    ("LOG-001","Logging","Remote logging destination configured","CISCO-006","implemented",None),
    ("LOG-002","Logging","Logging timestamps include date/time","CISCO-039","implemented",r"(?im)^\s*logging\b"),
    ("LOG-003","Logging","Console logging not set to debugging","CISCO-040","implemented",r"(?im)^\s*logging\s+console\b"),
    ("LOG-004","Logging","Logging not explicitly disabled","CISCO-041","implemented",None),
    ("LOG-005","Logging","Configuration changes logged (archive log config)","CISCO-085","implemented",None),
    ("MGMT-020","Management Access","TCP keepalives enabled for management sessions","CISCO-086","implemented",None),
    ("AUTH-020","Authentication","No well-known default password stored as type 0 or type 7","CISCO-087","implemented",None),
    ("TIME-001","Time","NTP server configured","CISCO-007","implemented",None),
    ("TIME-002","Time","NTP authentication enabled","CISCO-037","implemented",r"(?im)^\s*ntp\s+server\b"),
    ("TIME-003","Time","NTP access restrictions reviewed","CISCO-038","implemented",r"(?im)^\s*ntp\s+server\b"),
    ("TIME-004","Time","NTP control queries not permitted","CISCO-070","implemented",r"(?im)^\s*ntp\s+access-group\b"),
    ("IPV4-001","IPv4","Proxy ARP disabled on interfaces","CISCO-042","implemented",r"(?im)^\s*interface\s+"),
    ("IPV4-002","IPv4","ICMP redirects disabled on interfaces","CISCO-043","implemented",r"(?im)^\s*interface\s+"),
    ("IPV4-003","IPv4","Directed broadcasts disabled on interfaces","CISCO-044","implemented",r"(?im)^\s*interface\s+"),
    ("DISC-001","Network Discovery","CDP disabled globally","CISCO-008","implemented",None),
    ("DISC-002","Network Discovery","LLDP exposure reviewed","CISCO-048","implemented",None),
    ("L2-001","Layer 2","Trunk native VLAN not default VLAN 1","CISCO-045","implemented",r"(?im)^\s*switchport\s+mode\s+trunk\b"),
    ("L2-002","Layer 2","Trunk allowed VLANs restricted","CISCO-046","implemented",r"(?im)^\s*switchport\s+mode\s+trunk\b"),
    ("L2-003","Layer 2","DTP negotiation disabled","CISCO-047","implemented",r"(?im)^\s*switchport\s+mode\s+dynamic\b"),
    ("L2-004","Layer 2","BPDU Guard configured with PortFast","CISCO-049","implemented",r"(?im)^\s*spanning-tree\s+portfast\s+default\b"),
    ("L2-005","Layer 2","Legacy VTP version avoided","CISCO-050","implemented",r"(?im)^\s*vtp\s+version\b"),
    ("L2-006","Layer 2","DHCP snooping assessed on access switches","CISCO-051","implemented",r"(?im)^\s*switchport\s+mode\s+access\b"),
    ("L2-007","Layer 2","Dynamic ARP Inspection assessed with DHCP snooping","CISCO-052","implemented",r"(?im)^\s*ip\s+dhcp\s+snooping\b"),
    ("ACL-001","Network Filtering","Broad permit-any entries reviewed","CISCO-009","implemented",r"(?im)^\s*(?:ip\s+access-list|access-list)\b"),
    ("ACL-002","Network Filtering","Duplicate ACL entries reviewed","CISCO-011","implemented",r"(?im)^\s*(?:ip\s+access-list|access-list)\b"),
    ("ACL-003","Network Filtering","Potential ACL shadowing reviewed","CISCO-012","implemented",r"(?im)^\s*(?:ip\s+access-list|access-list)\b"),
    ("ACL-004","Network Filtering","ACL references and bindings resolved","CISCO-014","implemented",r"(?im)^\s*(?:ip\s+access-list|access-list)\b"),
    ("ACL-005","Network Filtering","Interface ACLs do not permit all traffic","CISCO-058","implemented",_IFACE_ACL),
    ("ACL-006","Network Filtering","Interface ACL permits are not open to any source","CISCO-059","implemented",_IFACE_ACL),
    ("ACL-007","Network Filtering","Interface ACL permits are not open to any destination","CISCO-060","implemented",_IFACE_ACL),
    ("ACL-008","Network Filtering","Interface ACL permits are protocol and port specific","CISCO-061","implemented",_IFACE_ACL),
    ("ACL-009","Network Filtering","Administrative services restricted by interface ACLs","CISCO-062","implemented",_IFACE_ACL),
    ("ACL-010","Network Filtering","Clear-text services not permitted by interface ACLs","CISCO-063","implemented",_IFACE_ACL),
    ("ACL-011","Network Filtering","Sensitive services restricted by interface ACLs","CISCO-064","implemented",_IFACE_ACL),
    ("ACL-012","Network Filtering","Legacy diagnostic services not permitted","CISCO-084","implemented",_IFACE_ACL),
    ("ACL-013","Network Filtering","Interface ACL entries log matches","CISCO-065","implemented",_IFACE_ACL),
    ("ACL-014","Network Filtering","Interface ACLs end with an explicit logged deny","CISCO-066","implemented",_IFACE_ACL),
    ("ACL-015","Network Filtering","ACL wildcard masks are contiguous","CISCO-067","implemented",r"(?im)^\s*(?:ip\s+access-list|access-list)\b"),
    ("ACL-016","Network Filtering","Unreferenced ACLs reviewed","CISCO-013","implemented",r"(?im)^\s*(?:ip\s+access-list|access-list)\b"),
    ("ROUTE-001","Routing","OSPF authentication on every participating interface","CISCO-019","implemented",r"(?im)^\s*router\s+ospf\b"),
    ("ROUTE-002","Routing","BGP authentication on every active peer","CISCO-020","implemented",r"(?im)^\s*router\s+bgp\b"),
    ("ROUTE-003","Routing","EIGRP authentication on every participating interface","CISCO-021","implemented",r"(?im)^\s*router\s+eigrp\b"),
    ("ROUTE-007","Routing","Routing authentication configuration consistent","CISCO-081","implemented",r"(?im)^\s*(?:ip\s+authentication|ip\s+ospf\s+authentication|key\s+chain)\b"),
    ("ROUTE-008","Routing","Route filters reference defined ACLs","CISCO-082","implemented",r"(?im)^\s*route-map\b"),
    ("ROUTE-009","Routing","Defined route-maps are in use","CISCO-083","implemented",r"(?im)^\s*route-map\b"),
    ("ROUTE-004","Routing","Static route filtering and failover reviewed",None,"manual",r"(?im)^\s*ip\s+route\b"),
    ("ROUTE-005","Routing","Route-map policy semantics reviewed",None,"manual",r"(?im)^\s*route-map\b"),
    ("ROUTE-006","Routing","Routing protocol prefix filters reviewed",None,"manual",r"(?im)^\s*(?:router\s+(?:bgp|ospf|eigrp)|route-map)\b"),
    ("IPV6-001","IPv6","IPv6 addressing and RA controls assessed",None,"not_assessed",r"(?im)^\s*(?:ipv6\s+unicast-routing|interface\s+.*|ipv6\s+address)\b"),
    ("THREAT-001","Threat Protection","Control-plane policing and protection assessed",None,"manual",r"(?im)^\s*(?:control-plane|policy-map\s+control-plane)\b"),
    ("REMOTE-001","Remote Access","IPsec/VPN crypto policy assessed",None,"manual",r"(?im)^\s*(?:crypto\s+isakmp|crypto\s+ikev2|crypto\s+map|crypto\s+ipsec)\b"),
    ("QOS-001","QoS","QoS and RSVP policy assessed",None,"not_assessed",r"(?im)^\s*(?:class-map|policy-map|ip\s+rsvp)\b"),
    ("DNS-001","Name Resolution","DNS server/client controls assessed",None,"manual",r"(?im)^\s*(?:ip\s+name-server|ip\s+dns)\b"),
    ("IFACE-001","Interfaces","Interface descriptions and administrative state reviewed",None,"manual",r"(?im)^\s*interface\s+"),
    ("IFACE-002","Interfaces","Unused switchports and access VLANs reviewed",None,"manual",r"(?im)^\s*interface\s+"),
    ("IFACE-003","Interfaces","Interface-level management protocol exposure reviewed",None,"manual",r"(?im)^\s*interface\s+"),
    ("IFACE-004","Interfaces","Routed interfaces have inbound filtering","CISCO-069","implemented",r"(?im)^\s*interface\s+"),
    ("IFACE-005","Interfaces","Unused interfaces shut down","CISCO-080","implemented",r"(?im)^\s*interface\s+"),
    ("STIG-001","DISA STIG","DISA STIG requirements assessed against exact STIG release",None,"not_assessed",None),
    ("CVE-001","Software Vulnerabilities","NIST NVD CVE correlation assessed against exact product and release",None,"not_assessed",None),
    ("PSIRT-001","Vendor Advisories","Cisco PSIRT advisory correlation assessed against exact product and release",None,"not_assessed",None),
]


CISCO_IOS_CATALOG = CATALOG

_POLICY = r"(?im)^\s*config\s+firewall\s+policy6?\s*$"
_ADMIN = None   # always applies: a FortiOS default is evaluated even when the backup omits the section
_GROUPS = r"(?im)^\s*config\s+firewall\s+(?:addrgrp6?|service\s+group|vipgrp)\s*$"
FORTIGATE_CATALOG = [
    ("FGT-MGMT-001","Administration","HTTP/Telnet administrative access disabled on interfaces","FGT-001","implemented",r"(?im)^\s*config\s+system\s+interface\s*$"),
    ("FGT-SNMP-001","SNMP","SNMPv1/v2c communities avoided","FGT-002","implemented",None),
    ("FGT-POL-001","Firewall Policy","Accept policies avoid broad all/all scope","FGT-003","implemented",_POLICY),
    ("FGT-LOG-001","Logging","Central log destination enabled","FGT-004","implemented",None),
    ("FGT-TIME-001","Time","NTP synchronisation enabled","FGT-005","partial",None),
    ("FGT-POL-002","Firewall Policy","Accept policies carry a business description","FGT-006","implemented",_POLICY),
    ("FGT-LOG-002","Logging","Traffic logging enabled on accept policies","FGT-007","implemented",_POLICY),
    ("FGT-POL-003","Firewall Policy","No always-on accept policy for all services","FGT-008","implemented",_POLICY),
    ("FGT-POL-004","Firewall Policy","No duplicate firewall policies","FGT-009","implemented",_POLICY),
    ("FGT-POL-005","Firewall Policy","Shadowed firewall policies reviewed","FGT-010","partial",_POLICY),
    ("FGT-POL-006","Firewall Policy","No policy hidden by an earlier policy with the opposite action (address and port ranges)","FGT-014","implemented",_POLICY),
    ("FGT-POL-007","Firewall Policy","No redundant policies (address and port ranges)","FGT-015","implemented",_POLICY),
    ("FGT-POL-008","Firewall Policy","No clear-text or administrative services open to any source","FGT-016","implemented",_POLICY),
    ("FGT-POL-009","Firewall Policy","No overlapping policies with opposite actions left to rule order (correlation)","FGT-020","implemented",_POLICY),
    ("FGT-AUTH-001","Authentication","Administrator password policy enabled","FGT-017","implemented",_ADMIN),
    ("FGT-MGMT-005","Management","Pre-login banner enabled","FGT-018","implemented",_ADMIN),
    ("FGT-AUTH-002","Authentication","Administrator lockout of at least 900 seconds after 3 failures","FGT-019","implemented",_ADMIN),
    ("FGT-OBJ-001","Objects","Unreferenced objects reviewed","FGT-011","partial",r"(?im)^\s*config\s+firewall\s+(?:address6?|addrgrp6?|service\s+custom|service\s+group|vip|vipgrp)\s*$"),
    ("FGT-OBJ-002","Objects","Object-group members resolve","FGT-012","implemented",_GROUPS),
    ("FGT-OBJ-003","Objects","No circular object-group membership","FGT-013","implemented",_GROUPS),
    ("FGT-ADMIN-001","Administration","Administrator trusted hosts restricted",None,"manual",r"(?im)^\s*config\s+system\s+admin\s*$"),
    ("FGT-ADMIN-002","Administration","Admin lockout threshold and idle timeout configured",None,"manual",None),
    ("FGT-ADMIN-003","Administration","Default admin account renamed or restricted",None,"manual",r"(?im)^\s*config\s+system\s+admin\s*$"),
    ("FGT-AUTH-001","Authentication","Administrator password policy enforced",None,"manual",None),
    ("FGT-CRYPTO-001","Cryptography","Strong crypto and minimum TLS version enforced",None,"manual",None),
    ("FGT-VPN-001","Remote Access","IPsec phase 1/phase 2 proposals reviewed",None,"manual",r"(?im)^\s*config\s+vpn\s+ipsec\s+phase1"),
    ("FGT-VPN-002","Remote Access","SSL-VPN exposure and settings reviewed",None,"manual",r"(?im)^\s*config\s+vpn\s+ssl\s+settings\s*$"),
    ("FGT-LOCAL-001","Management Plane","Local-in policies restrict management access",None,"manual",None),
    ("FGT-HA-001","High Availability","HA configuration and heartbeat security reviewed",None,"manual",r"(?im)^\s*config\s+system\s+ha\s*$"),
    ("FGT-UTM-001","Threat Protection","Security profiles applied to internet-facing accept policies",None,"manual",_POLICY),
    ("FGT-BANNER-001","Banner","Pre-login disclaimer configured",None,"manual",None),
    ("FGT-IPV6-001","IPv6","IPv6 policy and interface exposure assessed",None,"not_assessed",r"(?im)^\s*(?:config\s+firewall\s+policy6|set\s+ip6-)"),
    ("STIG-001","DISA STIG","DISA STIG requirements assessed against exact STIG release",None,"not_assessed",None),
    ("CVE-001","Software Vulnerabilities","NIST NVD CVE correlation assessed against exact product and release",None,"not_assessed",None),
    ("PSIRT-001","Vendor Advisories","Fortinet PSIRT advisory correlation assessed against exact product and release",None,"not_assessed",None),
]

UNSUPPORTED_CATALOG = [
    ("RULEPACK-001","Assessment Scope","Platform security rule pack executed",None,"not_assessed",None),
    ("STIG-001","DISA STIG","DISA STIG requirements assessed against exact STIG release",None,"not_assessed",None),
    ("CVE-001","Software Vulnerabilities","NVD CVE correlation assessed against exact product and release",None,"not_assessed",None),
    ("PSIRT-001","Vendor Advisories","Vendor PSIRT advisory correlation assessed against exact product and release",None,"not_assessed",None),
]

CATALOGS = {CISCO_IOS: CISCO_IOS_CATALOG, FORTIGATE: FORTIGATE_CATALOG}


def catalog_for(vendor: str):
    if vendor not in CATALOGS:
        from .packs import pack_for
        pack = pack_for(vendor)
        if pack:
            CATALOGS[vendor] = [(r.control, r.category, r.title, r.id, r.implementation, r.applies) for r in pack.rules]
    return CATALOGS.get(vendor, UNSUPPORTED_CATALOG)


def assess_device_coverage(config, findings, enabled_rules=None, all_rules=True):
    """Return per-control status for the device's own platform catalog; absence of a finding never implies a pass by itself."""
    failed_ids = {f.rule_id for f in findings}
    enabled = set(enabled_rules or [])
    results = []
    for control_id, domain, title, rule_id, implementation, applies in catalog_for(config.vendor):
        if applies and not re.search(applies, config.raw, re.I | re.M):
            status = "Not Applicable"
            reason = "The relevant configuration feature was not identified."
        elif implementation in {"implemented", "partial"} and rule_id and not all_rules and rule_id not in enabled:
            status = "Not Assessed"
            reason = "The mapped rule is disabled in the selected audit profile."
        elif implementation == "implemented":
            status = "Fail" if rule_id in failed_ids else "Pass"
            reason = ("A finding was generated by the mapped automated check." if status == "Fail"
                      else "The mapped automated check did not detect its failure condition.")
        elif implementation == "partial":
            status = "Fail" if rule_id and rule_id in failed_ids else "Manual Review"
            reason = ("A finding was generated by the partial automated check; validate the result."
                      if status == "Fail" else
                      "Automated reference parsing is partial; absence of a finding is not a pass.")
        elif implementation == "manual":
            status = "Manual Review"
            reason = "This area requires analyst review of design, topology, or feature semantics."
        else:
            status = "Not Assessed"
            reason = "No automated assessment engine is currently implemented for this control."
        results.append({
            "control_id": control_id, "domain": domain, "title": title,
            "rule_id": rule_id, "status": status, "reason": reason,
            "implementation": implementation
        })
    return results


def summarize_coverage(devices):
    counts = {"Pass": 0, "Fail": 0, "Not Applicable": 0, "Manual Review": 0, "Not Assessed": 0}
    domains = {}
    vendors = {}
    for device in devices:
        vendor_counts = vendors.setdefault(getattr(device, "vendor", "Unknown"), {k: 0 for k in counts})
        for item in getattr(device, "coverage", []):
            counts[item["status"]] = counts.get(item["status"], 0) + 1
            vendor_counts[item["status"]] = vendor_counts.get(item["status"], 0) + 1
            domain = item["domain"]
            domains.setdefault(domain, {k: 0 for k in counts})
            domains[domain][item["status"]] = domains[domain].get(item["status"], 0) + 1
    assessed = counts["Pass"] + counts["Fail"]
    applicable = sum(counts.values()) - counts["Not Applicable"]
    return {
        "total_controls": sum(counts.values()),
        "applicable_controls": applicable,
        "assessed_controls": assessed,
        "coverage_percent": round(assessed / max(1, applicable) * 100, 1),
        "counts": counts,
        "domains": domains,
        "vendors": {v: {**c, "coverage_percent": round((c["Pass"] + c["Fail"]) / max(1, sum(c.values()) - c["Not Applicable"]) * 100, 1)}
                    for v, c in vendors.items()},
        "disclaimer": "Coverage measures the proportion of catalog controls with an automated Pass/Fail result. Manual Review and Not Assessed are not passes."
    }


def _add_pack_catalogs() -> None:
    from .packs import packs
    for vendor in packs():
        catalog_for(vendor)


_add_pack_catalogs()
