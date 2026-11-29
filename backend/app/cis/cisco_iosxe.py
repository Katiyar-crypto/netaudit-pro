"""CIS Cisco IOS XE 17.x (v2.2.x) and 16.x (v2.2.0) checks. Keys are the 17.x recommendation numbers."""
from __future__ import annotations

import re

from ..packs.base import Ctx
from .engine import (FAIL, MANUAL, NA, PASS, absent, all_of, any_of, custom, each_block, manual, number, present,
                     rules, when)

VTY = r"^line vty\s+\d+"


def _active_vty(e):
    return [(h, k) for h, k in e.ctx.blocks(VTY)
            if not any(re.match(r"transport input none\s*$", t) for t, _ in k) and not any(t == "no exec" for t, _ in k)]


def _vty_each(child_rx, need, default_ok=None):
    def f(e):
        blocks = _active_vty(e)
        if not blocks:
            return (NA, "No VTY line accepts connections", [])
        if default_ok and default_ok(e):
            return (PASS, default_ok.__doc__ or "Covered by the default method list", [])
        bad = [h for h, k in blocks if not any(re.search(child_rx, t, re.I) for t, _ in k)]
        return (FAIL, f"{len(bad)} VTY block(s) without {need}", bad) if bad else (PASS, f"All VTY blocks have {need}", [blocks[0][0]])
    return f


def _default_login(e):
    """'aaa authentication login default' applies to lines without an explicit list"""
    return e.ctx.has(r"^aaa authentication login default\s")


def _transport_ssh(e):
    blocks = _active_vty(e)
    if not blocks:
        return (NA, "No VTY line accepts connections", [])
    bad = []
    for h, k in blocks:
        t = next(((x, n) for x, n in k if x.startswith("transport input")), None)
        if not t or t[0].split()[2:] != ["ssh"]:
            bad.append(t or h)
    return (FAIL, f"{len(bad)} VTY block(s) accept more than SSH (or rely on the default)", bad) if bad else (PASS, "VTY lines accept SSH only", [])


def _timeout(header, none_status=NA):
    def f(e):
        blocks = e.ctx.blocks(header)
        if not blocks:
            return (none_status, f"No {header.strip('^').split(chr(92))[0]} line configured", [])
        bad = []
        for h, k in blocks:
            t = next(((x, n) for x, n in k if x.startswith("exec-timeout")), None)
            if t:
                p = [int(x) for x in t[0].split()[1:3]] + [0]
                if (p[0] == 0 and p[1] == 0) or p[0] * 60 + p[1] > 600:
                    bad.append(t)
        return (FAIL, f"exec-timeout disabled or above 10 minutes: {bad[0][0]}", bad) if bad else \
            (PASS, "exec-timeout is 10 minutes or less (default 10 when not shown)", [blocks[0][0]])
    return f


def _privilege_1(e):
    users = e.ctx.find(r"^username\s+\S+")
    if not users:
        return (NA, "No local users", [])
    bad = [u for u in users if (m := re.search(r"privilege\s+(\d+)", u[0])) and int(m.group(1)) > 1]
    return (FAIL, f"{len(bad)} local user(s) above privilege 1", bad) if bad else (PASS, "Local users have privilege 1", [])


def _vty_acl_defined(e):
    names = {re.match(r"access-class\s+(\S+)", t).group(1) for h, k in _active_vty(e) for t, _ in k if t.startswith("access-class ")}
    if not names:
        return (FAIL, "No access-class is applied to VTY lines", [])
    missing = [n for n in names if not e.ctx.has(rf"^(ip access-list (standard|extended) {re.escape(n)}\s*$|access-list {re.escape(n)}\s)")]
    return (FAIL, "VTY access-class refers to undefined ACL(s): " + ", ".join(missing), []) if missing else \
        (PASS, "VTY ACL(s) defined: " + ", ".join(sorted(names)), [])


def _snmp_acl_defined(e):
    comms = e.ctx.find(r"^snmp-server community\s+")
    if not comms:
        return (NA, "No SNMP community configured", [])
    acls = {m.group(2) for t, _ in comms for m in [re.match(r"snmp-server community \S+ (view \S+ )?(?:RO|RW) (\S+)", t, re.I)] if m}
    if not acls:
        return (FAIL, "No community string is limited by an ACL", comms[:3])
    missing = [a for a in acls if not e.ctx.has(rf"^(ip access-list (standard|extended) {re.escape(a)}\s*$|access-list {re.escape(a)}\s)")]
    return (FAIL, "SNMP ACL(s) not defined: " + ", ".join(missing), []) if missing else (PASS, "SNMP ACL(s) defined", [])


def _archive_logging(e):
    for h, k in e.ctx.blocks(r"^archive\s*$"):
        if any(t == "log config" for t, _ in k) and any(t == "logging enable" for t, _ in k):
            return (PASS, "archive / log config / logging enable is configured", [h])
    return (FAIL, "archive / log config / logging enable is not configured", [])


def _trap_informational(e):
    t = e.ctx.find(r"^logging trap\s+\S+")
    if not t:
        return (PASS, "logging trap not set; the default level is informational", [])
    return (PASS, t[0][0], t[:1]) if re.search(r"\b(informational|6)\b", t[0][0]) else (FAIL, f"Trap level is not informational: {t[0][0]}", t[:1])


def _ntp_server_keys(e):
    servers = e.ctx.find(r"^ntp server\s+")
    if not servers:
        return (FAIL, "No NTP server configured", [])
    bad = [s for s in servers if not re.search(r"\bkey\s+\d+", s[0])]
    return (FAIL, f"{len(bad)} NTP server(s) without a key", bad) if bad else (PASS, "Every NTP server uses a key", [])


def _loopback(e):
    lo = [h for h, k in e.ctx.blocks(r"^interface Loopback\d+") if any(t.startswith("ip address ") for t, _ in k)]
    return (PASS, f"{len(lo)} loopback interface(s) with an address", lo[:2]) if lo else (FAIL, "No loopback interface with an IP address", [])


def _tunnels(e):
    t = e.ctx.find(r"^interface Tunnel\d+")
    return (MANUAL, f"{len(t)} tunnel interface(s) configured; confirm each is required", t[:5]) if t else (PASS, "No tunnel interfaces", [])


def _urpf(e):
    t = e.ctx.find(r"^\s+ip verify unicast (source )?reachable-via\b")
    return (MANUAL, f"uRPF configured on {len(t)} interface(s); confirm it covers every external interface", t[:5]) if t else \
        (FAIL, "No interface uses uRPF (ip verify unicast source reachable-via)", [])


def _external_acl(e):
    noacl = [h for h, k in e.ctx.blocks(r"^interface\s+\S+")
             if any(t.startswith("ip address ") and "no ip address" not in t for t, _ in k)
             and not any(re.match(r"ip access-group \S+ in", t) for t, _ in k) and not h[0].lower().startswith("interface loopback")]
    return (MANUAL, f"{len(noacl)} routed interface(s) have no inbound ACL; a finding only if any is external", noacl[:8]) if noacl else \
        (PASS, "Every routed interface has an inbound ACL", [])


def _bgp_passwords(e):
    from ..stig_checks import Cfg, _bgp, _effective, _real_neighbors
    asn, peers = _bgp(Cfg(e.raw))
    if asn is None:
        return (NA, "BGP is not configured", [])
    nbrs = _real_neighbors(peers)
    bad = [n for n in nbrs if not any(s.startswith("password ") for s in _effective(peers, n))]
    return (FAIL, f"{len(bad)} of {len(nbrs)} BGP neighbor(s) without a password: " + ", ".join(bad[:6]), []) if bad else \
        (PASS, f"All {len(nbrs)} BGP neighbor(s) have a password", [])


def _community_acl(e):
    bad = [h for h in e.ctx.find(r"^snmp-server community\s") if not re.match(r"snmp-server community \S+ (view \S+ )?(RO|RW) \S+", h[0], re.I)]
    return (FAIL, f"{len(bad)} community string(s) without an ACL", bad) if bad else (PASS, "Every community string is limited by an ACL", [])


def _hostname(e):
    h = e.ctx.find(r"^hostname\s+\S+")
    return (FAIL, "Hostname not set (or left as the default 'Router')", []) if not h or h[0][0].split()[1].lower() in ("router", "switch") else (PASS, h[0][0], h)


SNMP = r"^snmp-server\s"
EIGRP = r"^router eigrp\s"

# With no NTP server the gap is reported once, by 2.3.2; the items that refine NTP do not apply.
_NO_NTP = "No NTP server configured (see 2.3.2)"


CHECKS = {
    "1.1.1": present(r"^aaa new-model\s*$"),
    "1.1.2": present(r"^aaa authentication login\s"),
    "1.1.3": present(r"^aaa authentication enable default\s"),
    "1.1.4": custom(_vty_each(r"^login authentication\s", "login authentication", _default_login)),
    "1.1.5": when(r"^ip http (secure-)?server\s*$", present(r"^ip http authentication (aaa|local)\b"), "HTTP server is not enabled"),
    "1.1.6": present(r"^aaa accounting commands 15\s"),
    "1.1.7": present(r"^aaa accounting connection\s"),
    "1.1.8": present(r"^aaa accounting exec\s"),
    "1.1.9": present(r"^aaa accounting network\s"),
    "1.1.10": present(r"^aaa accounting system\s"),
    "1.2.1": custom(_privilege_1),
    "1.2.2": custom(_transport_ssh),
    "1.2.3": when(r"^line aux 0", each_block(r"^line aux 0", r"^no exec\s*$", "'no exec'"), "No auxiliary port"),
    "1.2.4": custom(_vty_acl_defined),
    "1.2.5": custom(_vty_each(r"^access-class\s+\S+\s+in\b", "an inbound access-class")),
    "1.2.6": custom(_timeout(r"^line aux 0")),
    "1.2.7": custom(_timeout(r"^line con 0")),
    "1.2.8": custom(_timeout(VTY)),
    "1.2.9": when(r"^ip http secure-server\s*$", present(r"^ip http max-connections\s+\d+"), "HTTPS server is not enabled"),
    "1.2.10": when(r"^ip http (secure-)?server\s*$", number(r"^ip http timeout-policy idle (\d+)", lambda v: v <= 600, "idle 600 seconds or less"),
                   "HTTP server is not enabled"),
    "1.3.1": present(r"^banner exec\s"),
    "1.3.2": present(r"^banner login\s"),
    "1.3.3": present(r"^banner motd\s"),
    "1.3.4": when(r"^ip admission\s", present(r"^ip admission auth-proxy-banner http\b"), "Web authentication (ip admission) is not used"),
    "1.4.1": present(r"^enable secret\s"),
    "1.4.2": present(r"^service password-encryption\s*$"),
    "1.4.3": when(r"^username\s", absent(r"^username\s+\S+\s+(.*\s)?password\s", "username ... password"), "No local users"),
    "1.5.1": custom(lambda e: (MANUAL, "SNMP is configured; confirm it is required", e.ctx.find(SNMP)[:2]) if e.ctx.has(SNMP)
                    else (PASS, "SNMP is not configured", [])),
    "1.5.2": absent(r"^snmp-server community private\b", "community 'private'"),
    "1.5.3": absent(r"^snmp-server community public\b", "community 'public'"),
    "1.5.4": absent(r"^snmp-server community \S+ (view \S+ )?RW\b", "read-write community"),
    "1.5.5": when(r"^snmp-server community\s", custom(_community_acl), "No SNMP community configured"),
    "1.5.6": custom(_snmp_acl_defined),
    "1.5.7": when(SNMP, present(r"^snmp-server host\s"), "SNMP is not configured"),
    "1.5.8": when(SNMP, present(r"^snmp-server enable traps snmp\b"), "SNMP is not configured"),
    "1.5.9": when(r"^snmp-server group \S+ v3\s", absent(r"^snmp-server group \S+ v3 (auth|noauth)\b", "v3 group without priv"), "No SNMPv3 group"),
    "1.5.10": when(r"^snmp-server (group|user)\s", manual("SNMPv3 users are not shown in the running configuration; check 'show snmp user' for AES 128 or stronger."),
                   "SNMPv3 is not configured"),
    "2.1.1.1.1": custom(_hostname),
    "2.1.1.1.2": present(r"^ip domain[ -]name\s"),
    "2.1.1.1.3": manual("RSA key size is not in the configuration; check 'show crypto key mypubkey rsa' for 2048 bits or more."),
    "2.1.1.1.4": number(r"^ip ssh time-out (\d+)", lambda v: v <= 60, "60 seconds or less", default_note="; the default is 120 seconds"),
    "2.1.1.1.5": number(r"^ip ssh authentication-retries (\d+)", lambda v: v <= 3, "3 retries or less", missing=PASS,
                        default_note="; the default is 3"),
    "2.1.1.2": present(r"^ip ssh version 2\s*$"),
    "2.1.2": present(r"^no cdp run\s*$"),
    "2.1.3": present(r"^no ip bootp server\s*$"),
    "2.1.4": present(r"^no service dhcp\s*$"),
    "2.1.5": present(r"^service tcp-keepalives-in\s*$"),
    "2.1.6": present(r"^service tcp-keepalives-out\s*$"),
    "2.1.7": present(r"^no service pad\s*$"),
    "2.2.1": custom(_archive_logging),
    "2.2.2": present(r"^logging buffered \d+"),
    "2.2.3": present(r"^logging console critical\s*$"),
    "2.2.4": present(r"^logging (host )?(vrf \S+ )?\d+\.\d+\.\d+\.\d+|^logging host \S+", "logging host"),
    "2.2.5": custom(_trap_informational),
    "2.2.6": present(r"^service timestamps debug datetime\b"),
    "2.2.7": present(r"^logging source-interface\s"),
    "2.2.8": all_of(present(r"^login on-failure log\b"), present(r"^login on-success log\b")),
    "2.3.1.1": when(r"^ntp (server|peer)\s", present(r"^ntp authenticate\s*$"), _NO_NTP),
    "2.3.1.2": when(r"^ntp (server|peer)\s", present(r"^ntp authentication-key\s+\d+"), _NO_NTP),
    "2.3.1.3": when(r"^ntp (server|peer)\s", present(r"^ntp trusted-key\s+\d+"), _NO_NTP),
    "2.3.1.4": when(r"^ntp (server|peer)\s", custom(_ntp_server_keys), _NO_NTP),
    "2.3.2": present(r"^ntp server\s"),
    "2.4.1": custom(_loopback),
    "2.4.2": when(r"^(tacacs|radius)[ -]server\s|^aaa group server\s", present(r"^ip (tacacs|radius) source-interface\s|^\s+ip (tacacs|radius) source-interface\s",
                                                                                "ip tacacs/radius source-interface"), "No AAA servers configured"),
    "2.4.3": when(r"^ntp (server|peer)\s", present(r"^ntp source Loopback\d+", "ntp source Loopback"), _NO_NTP),
    "2.4.4": present(r"^ip tftp source-interface Loopback\d+", "ip tftp source-interface Loopback<n>"),
    "3.1.1": present(r"^no ip source-route\s*$"),
    "3.1.2": rules("CISCO-042"),
    "3.1.3": custom(_tunnels),
    "3.1.4": custom(_urpf),
    "3.2.1": manual("Confirm the external interface ACL denies private, loopback and other bogon source addresses."),
    "3.2.2": custom(_external_acl),
    "3.3.1.1": when(EIGRP, present(r"^key chain\s"), "EIGRP is not configured"),
    "3.3.1.2": when(EIGRP, present(r"^\s+key \d+\s*$"), "EIGRP is not configured"),
    "3.3.1.3": when(EIGRP, present(r"^\s+key-string\s"), "EIGRP is not configured"),
    "3.3.1.4": when(EIGRP, present(r"^\s+address-family ipv4 (unicast )?(vrf \S+ )?autonomous-system \d+"), "EIGRP is not configured"),
    "3.3.1.5": when(EIGRP, present(r"^\s+af-interface default\s*$"), "EIGRP is not configured"),
    "3.3.1.6": when(EIGRP, any_of(present(r"^\s+authentication key-chain\s"), present(r"^\s+ip authentication key-chain eigrp\s")), "EIGRP is not configured"),
    "3.3.1.7": when(EIGRP, any_of(present(r"^\s+authentication mode (md5|hmac-sha-256)\b"), present(r"^\s+ip authentication mode eigrp \d+ md5\b")),
                    "EIGRP is not configured"),
    "3.3.1.8": when(EIGRP, rules("CISCO-021"), "EIGRP is not configured"),
    "3.3.1.9": when(EIGRP, any_of(present(r"^\s+ip authentication mode eigrp\s"), present(r"^\s+authentication mode (md5|hmac-sha-256)\b")),
                    "EIGRP is not configured"),
    "3.3.2.1": when(r"^router ospf\s", any_of(present(r"^\s+area \S+ authentication message-digest\b"), present(r"^\s+ip ospf authentication message-digest\b")),
                    "OSPF is not configured"),
    "3.3.2.2": when(r"^router ospf\s", rules("CISCO-019"), "OSPF is not configured"),
    "3.3.3.1": custom(_bgp_passwords),
}

# 16.x v2.2.0 recommendations numbered differently from 17.x (same requirement); others share the 17.x number.
IOSXE16_TO_17 = {"1.2.10": "1.2.9", "1.2.11": "1.2.10"}
CHECKS16 = {**{k16: CHECKS[k17] for k16, k17 in IOSXE16_TO_17.items() if k17 in CHECKS},
            **{k: v for k, v in CHECKS.items() if k not in IOSXE16_TO_17.values()},
            "1.2.9": when(r"^line aux 0", each_block(r"^line aux 0", r"^transport input none\s*$", "'transport input none'"), "No auxiliary port")}
