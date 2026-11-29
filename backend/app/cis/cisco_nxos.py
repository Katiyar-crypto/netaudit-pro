"""CIS Cisco NX-OS Benchmark v1.2.1 checks."""
from __future__ import annotations

import re

from ..packs.base import Ctx, child
from ..parser import CISCO_NXOS
from .engine import (FAIL, MANUAL, NA, PASS, absent, all_of, any_of, custom, each_block, manual, number, present, rules, when)


def _servers(proto: str):
    def f(e):
        if not e.ctx.has(rf"^({proto}-server host|feature {proto}\+?)\b"):
            return (NA, f"{proto.upper()} is not configured", [])
        hosts = e.ctx.find(rf"^{proto}-server host\s+\S+")
        groups = [k for _, k in e.ctx.blocks(rf"^aaa group server {proto}\+?\s+\S+")]
        in_group = max((sum(1 for t, _ in k if t.startswith("server ")) for k in groups), default=0)
        if len(hosts) >= 2 and in_group >= 2:
            return (PASS, f"{len(hosts)} {proto.upper()} servers, {in_group} in the server group", hosts[:2])
        return (FAIL, f"{len(hosts)} {proto.upper()} server(s) defined, {in_group} in a server group (2 or more needed)", hosts[:2])
    return f


def _timeout(header):
    def f(e):
        blocks = e.ctx.blocks(header)
        if not blocks:
            return (FAIL, f"No {header.strip('^$').replace(chr(92) + 's*', '')} exec-timeout (default never)", [])
        for h, k in blocks:
            t = child(k, r"^exec-timeout\s+(\d+)")
            if not t:
                return (FAIL, f"{h[0]}: no exec-timeout (default never)", [h])
            v = int(t[0].split()[1])
            if v == 0 or v > 10:
                return (FAIL, f"{h[0]}: {t[0]}", [t])
        return (PASS, "exec-timeout 10 minutes or less", [])
    return f


def _l3_each(child_rx, need, include_vlan_only=False):
    def f(e):
        l3 = [(h, k) for h, k in e.ctx.blocks(r"^interface\s+\S+") if child(k, r"^ip address\s")
              and not h[0].lower().startswith(("interface mgmt", "interface loopback"))
              and (not include_vlan_only or h[0].lower().startswith("interface vlan"))]
        if not l3:
            return (NA, "No layer 3 interfaces", [])
        bad = [h for h, k in l3 if not child(k, child_rx)]
        return (FAIL, f"{len(bad)} of {len(l3)} layer 3 interface(s) without {need}", bad[:8]) if bad else (PASS, f"All layer 3 interfaces have {need}", [])
    return f


def _backup_job(remote: bool):
    def f(e):
        jobs = [(h, k) for h, k in e.ctx.blocks(r"^scheduler job name\s+\S+")]
        rx = r"copy running-config (scp|sftp|tftp|ftp)://" if remote else r"copy running-config\s"
        ok = [h for h, k in jobs if any(re.search(rx, t) for t, _ in k)]
        return (PASS, f"Backup job: {ok[0][0]}", ok[:1]) if ok else (FAIL, "No scheduler job copies the running configuration" + (" off the switch" if remote else ""), [])
    return f


BGP, OSPF, EIGRP = r"^router bgp\s", r"^router ospf\s", r"^router eigrp\s"
CHECKS = {
    "1.1.1.1": custom(_servers("tacacs")),
    "1.1.1.2": custom(lambda e: (PASS, "Local account(s) with SSH keys", e.ctx.find(r"^username \S+ sshkey\s")[:2]) if e.ctx.has(r"^username \S+ sshkey\s")
                    else (MANUAL, "No local SSH keys; confirm whether key-based local login is required", [])),
    "1.1.1.3": custom(_servers("radius")),
    "1.1.2.1": present(r"^aaa authentication login default group\s+\S+"),
    "1.2.1": rules("NXOS-002"),
    "1.2.2": present(r"^login block-for\s+\d+\s+attempts\s+\d+\s+within\s+\d+"),
    "1.2.3": number(r"^ssh login-attempts (\d+)", lambda v: v <= 3, "3 or fewer", missing=PASS, default_note="; the default is 3"),
    "1.2.4": custom(_timeout(r"^line console\s*$")),
    "1.2.5": custom(_timeout(r"^line vty\s*$")),
    "1.2.6": each_block(r"^line vty\s*$", r"^session-limit\s+\d+", "session-limit", none=FAIL),
    "1.2.7": absent(r"^feature telnet\s*$"),
    "1.3.1": present(r"^banner motd\s"),
    "1.3.2": present(r"^banner exec\s"),
    "1.4.1": absent(r"^no password strength-check\s*$", "'no password strength-check'"),
    "1.4.2": present(r"^feature password encryption aes\b"),
    "1.4.3": present(r"^(userpassphrase default-lifetime|username \S+ passphrase lifetime)\s+\d+", "userpassphrase default-lifetime"),
    "1.4.4": number(r"^userpassphrase min-length (\d+)", lambda v: v >= 15, "15 characters or more", default_note="; the default is 8"),
    "1.5.1": present(r"^logging server\s"),
    "1.5.2": number(r"^logging level authpriv (\d+)", lambda v: v >= 5, "authpriv level 5 or higher"),
    "1.5.3": present(r"^feature netflow\s*$"),
    "1.5.4": custom(lambda e: (PASS, e.ctx.find(r"^logging timestamp\s")[0][0], []) if e.ctx.has(r"^logging timestamp\s")
                    else (MANUAL, "Logging timestamp is the default (seconds); confirm this meets the requirement", [])),
    "1.6.1": custom(lambda e: (lambda n: (PASS, f"{n} NTP servers", []) if n >= 2 else (FAIL, f"{n} NTP server(s); at least 2 required", []))(
        len(e.ctx.find(r"^ntp server\s")))),
    "1.6.2": present(r"^clock timezone\s"),
    "1.6.3": custom(lambda e: (NA, "Time zone is UTC/GMT or not set", []) if not e.ctx.has(r"^clock timezone\s") or e.ctx.has(r"^clock timezone (UTC|GMT)\b")
                    else (PASS if e.ctx.has(r"^clock summer-time\s") else MANUAL,
                          "clock summer-time configured" if e.ctx.has(r"^clock summer-time\s") else "Local time zone without summer-time; confirm whether daylight saving applies", [])),
    "1.6.4": when(r"^ntp server\s", rules("NXOS-007"), "No NTP servers"),
    "1.7.1": absent(r"^boot poap enable\s*$", "'boot poap enable'"),
    "1.7.2": absent(r"^boot order\s+.*\bpxe\b", "PXE boot order"),
    "1.7.3": when(r"^ssh key rsa\s", rules("NXOS-014"), "SSH key size is not in the configuration; check 'show ssh key'"),
    "1.8.1": present(r"^fips mode enable\s*$"),
    "1.9.1": all_of(absent(r"^snmp-server community\s"), absent(r"^snmp-server host \S+ .*version (1|2c)\b", "SNMP v1/v2c host")),
    "1.9.2": present(r"^snmp-server enable traps\b"),
    "1.9.3": present(r"^snmp-server source-interface (traps|informs)\s"),
    "1.9.4": absent(r"^snmp-server community \S+ (group network-admin|rw)\b", "read-write community"),
    "1.10": custom(lambda e: (PASS, "mgmt0 is in the management VRF", []) if any(child(k, r"^vrf member management\s*$") and child(k, r"^ip address\s")
                                                                              for _, k in e.ctx.blocks(r"^interface mgmt0\s*$"))
                   else (FAIL, "mgmt0 is not used in the management VRF", [])),
    "2.1.1": custom(lambda e: (FAIL, "CoPP is disabled", e.ctx.find(r"^no copp\b")) if e.ctx.has(r"^no copp\b") else
                    (PASS, e.ctx.find(r"^copp profile\s")[0][0], []) if e.ctx.has(r"^copp profile\s") else
                    (MANUAL, "CoPP profile not in the configuration; check 'show copp status'", [])),
    "3.1.1.1": when(EIGRP, present(r"^\s+ip authentication key-chain eigrp\s|^\s+authentication key-chain\s"), "EIGRP is not configured"),
    "3.1.1.2": when(EIGRP, present(r"^\s+(passive-interface default|ip passive-interface eigrp\s)"), "EIGRP is not configured"),
    "3.1.1.3": when(EIGRP, present(r"^\s+log-adjacency-changes\b"), "EIGRP is not configured"),
    "3.1.2.1": when(BGP, present(r"^\s+log-neighbor-changes\b"), "BGP is not configured"),
    "3.1.2.2": when(BGP, present(r"^\s+maximum-prefix\s+\d+"), "BGP is not configured"),
    "3.1.2.3": when(BGP, rules("NXOS-016"), "BGP is not configured"),
    "3.1.3.1": when(OSPF, present(r"^\s+(passive-interface default|ip ospf passive-interface)\b"), "OSPF is not configured"),
    "3.1.3.2": when(OSPF, rules("NXOS-017"), "OSPF is not configured"),
    "3.1.3.3": when(OSPF, present(r"^\s+log-adjacency-changes\b"), "OSPF is not configured"),
    "3.1.4.1": custom(_l3_each(r"^ip verify unicast source reachable-via\b", "uRPF", include_vlan_only=True)),
    "3.1.4.2": when(r"^router (bgp|ospf|eigrp)\s", present(r"^interface loopback\d+", "loopback interface"), "No routing protocol configured"),
    "3.1.4.3": manual("Confirm routing protocols use unicast peering only (no multicast-based neighbour discovery where avoidable)."),
    "3.1.4.4": when(r"^\s+hsrp\s+\d+", present(r"^\s+authentication md5\s"), "HSRP is not configured"),
    "3.2.1.1": when(r"^\s+ipv6 address\s", present(r"^\s*ipv6 nd raguard\b"), "IPv6 is not configured"),
    "3.2.2": custom(_l3_each(r"^no ip redirects\s*$", "'no ip redirects'")),
    "3.2.3": absent(r"^\s+ip proxy-arp\b"),
    "3.2.4": rules("NXOS-019"),
    "3.2.5": present(r"^no ip source-route\s*$"),
    "3.3.1": custom(lambda e: (MANUAL, "DHCP snooping is enabled; confirm trusted ports are only those facing DHCP servers", [])
                    if e.ctx.has(r"^ip dhcp snooping\s*$") else (FAIL, "DHCP snooping is not enabled", [])),
    "3.3.2": present(r"^\s+storm-control\s", "storm-control on interfaces"),
    "3.4.1": manual("Confirm LLDP is disabled on interfaces facing untrusted devices."),
    "3.4.2": manual("Confirm CDP is disabled on interfaces facing untrusted devices."),
    "3.5.1": when(r"^feature (fcoe|fport-channel-trunk|npiv|fabric-binding)\b", manual("Review Fibre Channel settings."), "Fibre Channel is not used"),
    "3.5.2": when(r"^feature fcoe\b|^zone\s", manual("Review FCoE zoning."), "FCoE is not used"),
    "4.1": custom(_backup_job(False)),
    "4.2": custom(_backup_job(True)),
    "4.3": manual("Configuration-change alerts are raised by the logging/monitoring system, not on the switch."),
}

BENCHMARKS = [("nxos", CISCO_NXOS, CHECKS, lambda f: True, lambda parsed: Ctx(parsed.raw))]
