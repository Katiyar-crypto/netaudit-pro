"""CIS Cisco ASA 9.x Firewall Benchmark v1.1.0 checks. Untrusted interfaces = security-level 0 interfaces."""
from __future__ import annotations

import re

from ..packs.base import Ctx, child
from ..parser import CISCO_ASA
from .engine import (FAIL, MANUAL, NA, PASS, absent, all_of, custom, manual, number, present, rules, when)

LEVELS = {"emergencies": 0, "alerts": 1, "critical": 2, "errors": 3, "warnings": 4, "notifications": 5, "informational": 6, "debugging": 7}


def _sec0(e) -> list[str]:
    out = []
    for (h, _), kids in e.ctx.blocks(r"^interface\s+\S+"):
        n, lvl = child(kids, r"^nameif\s+\S+"), child(kids, r"^security-level\s+\d+")
        if n and lvl and lvl[0].split()[-1] == "0":
            out.append(n[0].split()[1])
    return out


def _per_untrusted(stmt: str, need: str):
    """stmt contains {if}; every security-level 0 interface needs a matching statement."""
    def f(e):
        names = _sec0(e)
        if not names:
            return (MANUAL, "No security-level 0 interface; identify untrusted interfaces manually", [])
        bad = [n for n in names if not e.ctx.has(stmt.format(**{"if": re.escape(n)}))]
        return (FAIL, f"{need} missing on: " + ", ".join(bad), []) if bad else (PASS, f"{need} on every untrusted interface", [])
    return f


def _mgmt_restricted(proto: str):
    def f(e):
        lines = e.ctx.find(rf"^{proto}\s+(\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+|\S*:\S*)\s+\S+\s*$")
        if not lines:
            return (NA, f"No {proto} management access lines", [])
        anyl = [l for l in lines if re.match(rf"^{proto}\s+(0\.0\.0\.0\s+0\.0\.0\.0|::/0)\s", l[0])]
        return (FAIL, f"{proto} allowed from any address", anyl) if anyl else (PASS, f"{proto} limited to specific sources", lines[:2])
    return f


def _level(rx: str, ok, need: str, missing=FAIL):
    def f(e):
        hits = e.ctx.find(rx)
        if not hits:
            return (missing, f"Not configured ({need})", [])
        word = hits[0][0].split()[-1]
        v = int(word) if word.isdigit() else LEVELS.get(word, -1)
        return (PASS, hits[0][0], hits[:1]) if ok(v) else (FAIL, f"{hits[0][0]} ({need})", hits[:1])
    return f


def _password_policy(e):
    need = {"minimum-length": 14, "minimum-numeric": 1, "minimum-lowercase": 1, "minimum-uppercase": 1, "minimum-special": 1}
    bad = []
    for k, v in need.items():
        m = e.ctx.first(rf"^password-policy {k}\s+(\d+)")
        if not m or int(m.group(1)) < v:
            bad.append(f"{k} {m.group(1) if m else 'not set'} (needs {v}+)")
    return (FAIL, "Password policy: " + "; ".join(bad), []) if bad else (PASS, "Password policy meets length and complexity", [])


def _unused_interfaces(e):
    bad = [h for h, k in e.ctx.blocks(r"^interface\s+\S+")
           if not child(k, r"^nameif\s") and not child(k, r"^shutdown\s*$") and not child(k, r"^(management-only|no nameif)\b")
           and "." not in h[0] and not child(k, r"^channel-group\s")]
    return (FAIL, f"{len(bad)} interface(s) without a nameif are not shut down", bad[:8]) if bad else (PASS, "Unused interfaces are shut down", [])


def _bgp(e):
    nbrs = {t.split()[1]: n for t, n in e.ctx.find(r"^\s+neighbor\s+\S+\s+remote-as\s")}
    if not nbrs:
        return (NA, "BGP is not configured", [])
    pw = {t.split()[1] for t, _ in e.ctx.find(r"^\s+neighbor\s+\S+\s+password\s")}
    bad = [n for n in nbrs if n not in pw]
    return (FAIL, f"{len(bad)} BGP neighbor(s) without a password", []) if bad else (PASS, "All BGP neighbors have a password", [])


def _explicit_deny(e):
    acls = e.ctx.values(r"^access-group\s+(\S+)\s+(?:in|out)\s+interface\s")
    if not acls:
        return (NA, "No interface access-groups", [])
    bad = []
    for a in acls:
        entries = e.ctx.find(rf"^access-list {re.escape(a)} (?:line \d+ )?extended\s")
        if not entries or not re.search(r"\bdeny\s+ip\s+any[46]?\s+any[46]?\b", entries[-1][0]):
            bad.append(a)
    return (FAIL, "ACL(s) without a final explicit 'deny ip any any': " + ", ".join(bad), []) if bad else (PASS, "Applied ACLs end with an explicit deny", [])


def _internet_level(e):
    named = [(h, k) for h, k in e.ctx.blocks(r"^interface\s+\S+") if child(k, r"^nameif\s+(outside|internet|wan|untrust\S*)\s*$")]
    bad = [h for h, k in named if not child(k, r"^security-level\s+0\s*$")]
    if bad:
        return (FAIL, "Internet-facing interface(s) not at security-level 0", bad)
    return (PASS, "Internet-facing interface(s) at security-level 0", []) if named or _sec0(e) else \
        (MANUAL, "No interface identifiable as internet-facing", [])


def _snmp_users_sha(e):
    users = e.ctx.find(r"^snmp-server user\s+\S+\s+\S+\s+v3\b")
    if not users:
        return (NA, "No SNMPv3 users in the configuration", [])
    bad = [u for u in users if not re.search(r"\bauth\s+sha", u[0], re.I)]
    return (FAIL, f"{len(bad)} SNMPv3 user(s) not using SHA", bad) if bad else (PASS, "SNMPv3 users authenticate with SHA", [])


def _snmp_hosts_v3(e):
    hosts = e.ctx.find(r"^snmp-server host\s")
    if not hosts:
        return (NA, "No SNMP hosts", [])
    bad = [h for h in hosts if not re.search(r"\bversion 3\b", h[0])]
    return (FAIL, f"{len(bad)} SNMP host(s) not using version 3", bad) if bad else (PASS, "SNMP hosts use version 3", [])


SNMP = r"^snmp-server\s"
def _ssh_v2(e):
    """ASA 9.12 and later support only SSH version 2 (release notes for 9.12(1)), so an absent 'ssh version 2' passes."""
    if e.ctx.has(r"^ssh version 1(\s+2)?\s*$"):
        return (FAIL, "SSH version 1 is allowed", e.ctx.find(r"^ssh version 1"))
    if e.ctx.has(r"^ssh version 2\s*$"):
        return (PASS, "ssh version 2", e.ctx.find(r"^ssh version 2\s*$"))
    m = re.match(r"(\d+)\.(\d+)", str(((getattr(e.parsed, "metadata", {}) or {}).get("device_facts", {}) or {}).get("os_version") or ""))
    if m and (int(m.group(1)), int(m.group(2))) >= (9, 12):
        return (PASS, f"ASA {m.group(1)}.{m.group(2)} supports only SSH version 2 (version 1 was removed in 9.12)", [])
    return (FAIL, "Not configured: ssh version 2 (releases before 9.12 also accept SSH version 1)", [])


CHECKS = {
    "1.1.1": present(r"^(passwd|password)\s+(?!encryption\b)\S+", "logon password (passwd)"),
    "1.1.2": present(r"^enable password\s+\S+"),
    "1.1.3": present(r"^password encryption aes\s*$"),
    "1.1.4": present(r"^no service password-recovery\s*$"),
    "1.1.5": custom(_password_policy),
    "1.2.1": present(r"^domain-name\s+\S+"),
    "1.2.2": custom(lambda e: (FAIL, "Hostname not set or default", []) if not e.ctx.has(r"^hostname\s+(?!ciscoasa\s*$)\S+")
                    else (PASS, e.ctx.find(r"^hostname\s")[0][0], e.ctx.find(r"^hostname\s")[:1])),
    "1.2.3": present(r"^failover\s*$"),
    "1.2.4": custom(_unused_interfaces),
    "1.3.1": manual("Verify the image hash with 'verify /md5 <image>' against Cisco's published hash."),
    "1.3.2": manual("Run 'show software authenticity running' and confirm the image is signed by CiscoSystems."),
    "1.4.1.1": number(r"^aaa local authentication attempts max-fail (\d+)", lambda v: v <= 3, "3 or fewer failed attempts"),
    "1.4.1.2": manual("Confirm one local emergency account exists for use when AAA servers are unreachable."),
    "1.4.1.3": absent(r"^username\s+(admin|asa|cisco|pix|root)\s", "known default account names"),
    "1.4.2.1": present(r"^aaa-server\s+\S+\s+protocol\s+(tacacs\+|radius)\b", "TACACS+ or RADIUS server group"),
    "1.4.3.1": present(r"^aaa authentication enable console\s+\S+"),
    "1.4.3.2": present(r"^aaa authentication http console\s+\S+"),
    "1.4.3.3": present(r"^aaa authentication secure-http-client\s*$"),
    "1.4.3.4": present(r"^aaa authentication ssh console\s+\S+"),
    "1.4.4.1": present(r"^aaa authorization command\s+\S+"),
    "1.4.4.2": present(r"^aaa authorization exec\s"),
    "1.4.5.1": present(r"^aaa accounting command\s"),
    "1.4.5.2": present(r"^aaa accounting ssh console\s+\S+"),
    "1.4.5.3": present(r"^aaa accounting (enable|serial) console\s+\S+", "aaa accounting enable console"),
    "1.5.1": present(r"^banner asdm\s"),
    "1.5.2": present(r"^banner exec\s"),
    "1.5.3": present(r"^banner login\s"),
    "1.5.4": present(r"^banner motd\s"),
    "1.6.1": custom(_mgmt_restricted("ssh")),
    "1.6.2": custom(lambda e: _ssh_v2(e)),
    "1.6.3": manual("RSA key size is not in the configuration; check 'show crypto key mypubkey rsa' for 2048 bits or more."),
    "1.6.4": present(r"^ssh scopy enable\s*$"),
    "1.6.5": rules("ASA-001"),
    "1.7.1": when(r"^http server enable", custom(_mgmt_restricted("http")), "HTTP server (ASDM) is not enabled"),
    "1.7.2": present(r"^ssl server-version\s+tlsv1\.[23]\b", "ssl server-version tlsv1.2"),
    "1.7.3": present(r'^ssl cipher tlsv1\.2 custom\s+"?[^"]*AES256', 'ssl cipher tlsv1.2 custom "AES256-SHA"'),
    "1.8.1": number(r"^console timeout (\d+)", lambda v: 1 <= v <= 5, "1-5 minutes", default_note="; the default 0 never times out"),
    "1.8.2": number(r"^ssh timeout (\d+)", lambda v: v <= 5, "5 minutes or less", missing=PASS, default_note="; the default is 5"),
    "1.8.3": when(r"^http server enable", number(r"^http server idle-timeout (\d+)", lambda v: v <= 5, "5 minutes or less",
                                                  default_note="; the default is 20"), "HTTP server (ASDM) is not enabled"),
    "1.9.1.1": present(r"^ntp authenticate\s*$"),
    "1.9.1.2": present(r"^ntp authentication-key\s+\d+\s"),
    "1.9.1.3": present(r"^ntp server\s+\S+.*\bkey\s+\d+", "ntp server with key"),
    "1.9.2": present(r"^clock timezone\s"),
    "1.10.1": present(r"^logging enable\s*$"),
    "1.10.2": absent(r"^logging monitor\s"),
    "1.10.3": present(r"^logging host\s"),
    "1.10.4": present(r"^logging device-id\s"),
    "1.10.5": custom(_level(r"^logging history\s+\S+", lambda v: v >= 5, "level 5 or higher")),
    "1.10.6": present(r"^logging timestamp\b"),
    "1.10.7": number(r"^logging buffer-size (\d+)", lambda v: v >= 524288, "524288 bytes or more", default_note="; the default is 4096"),
    "1.10.8": custom(_level(r"^logging buffered\s+\S+", lambda v: v >= 3, "level 3 or higher")),
    "1.10.9": custom(_level(r"^logging trap\s+\S+", lambda v: v >= 5, "level 5 or higher")),
    "1.10.10": present(r"^logging mail\s+(critical|alerts|emergencies|[0-2])\b", "logging mail critical"),
    "1.11.1": when(r"^snmp-server group\s", all_of(present(r"^snmp-server group \S+ v3 priv\b"), absent(r"^snmp-server group \S+ v3 (auth|noauth)\b")),
                   "No SNMP groups"),
    "1.11.2": custom(_snmp_users_sha),
    "1.11.3": custom(_snmp_hosts_v3),
    "1.11.4": absent(r"^no snmp-server enable traps snmp\b", "'no snmp-server enable traps snmp' (enabled by default)"),
    "1.11.5": when(SNMP, absent(r"^snmp-server (community public\b|host .*\bcommunity public\b)", "community 'public'"), "SNMP is not configured"),
    "2.1.1": when(r"^router ospf\s", present(r"(authentication message-digest|ospf message-digest-key)", "OSPF message-digest authentication"),
                  "OSPF is not configured"),
    "2.1.2": when(r"^router eigrp\s", all_of(present(r"^\s+authentication key eigrp\s"), present(r"^\s+authentication mode eigrp\s")),
                  "EIGRP is not configured"),
    "2.1.3": custom(_bgp),
    "2.2": custom(_per_untrusted(r"^sysopt noproxyarp {if}\s*$", "sysopt noproxyarp")),
    "2.3": absent(r"^no dns-guard\s*$", "'no dns-guard' (enabled by default)"),
    "2.4": custom(lambda e: (lambda hits: (FAIL, "DHCP server enabled on an untrusted interface", hits) if hits else (PASS, "No DHCP server on untrusted interfaces", []))(
        [h for n in _sec0(e) for h in e.ctx.find(rf"^dhcpd enable {re.escape(n)}\s*$")])),
    "2.5": custom(_per_untrusted(r"^icmp deny any (\S+ )?{if}\s*$", "icmp deny any")),
    "3.1": all_of(present(r"^dns domain-lookup\s+\S+"), present(r"^\s*name-server\s+\S+", "dns server-group name-server")),
    "3.2": custom(_per_untrusted(r"^ip audit interface {if}\s+\S+", "ip audit interface")),
    "3.3": custom(_per_untrusted(r"^fragment chain 1 {if}\s*$", "fragment chain 1")),
    "3.4": manual("Review non-default application inspection (policy-map global_policy) against the services in use."),
    "3.5": manual("Review connection limits and TCP intercept (set connection) for untrusted interfaces."),
    "3.6": present(r"^threat-detection statistics tcp-intercept\b"),
    "3.7": rules("ASA-020"),
    "3.8": custom(_internet_level),
    "3.9": present(r"^dynamic-filter enable\b"),
    "3.10": present(r"^filter activex\s"),
    "3.11": present(r"^filter java\s"),
    "3.12": custom(_explicit_deny),
    "3.13": manual("Confirm 'sysopt connection permit-vpn' is disabled or VPN traffic is filtered by ACLs (vpn-filter)."),
}

BENCHMARKS = [("asa9", CISCO_ASA, CHECKS, lambda f: True, lambda parsed: Ctx(parsed.raw))]
