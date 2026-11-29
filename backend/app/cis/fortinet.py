"""CIS FortiGate 7.4.x (v1.0.1) and 7.0.x (v1.4.1) Benchmark checks.

FortiOS backups list only settings changed from their defaults, so each check states what a missing setting means
(the FortiOS default). The configuration is flattened to statements such as
'system global: set admintimeout 5' or 'system admin [admin]: set trusthost1 ...'.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..packs.base import Ctx
from ..parser import FORTIGATE
from .engine import FAIL, MANUAL, NA, PASS, absent, all_of, custom, manual, number, present, rules, when

WRAPPERS = {"vdom", "global"}      # 'config vdom' is followed by 'edit <vdom>'; 'config global' is not


def fortios_statements(raw: str) -> list[tuple[str, int]]:
    out, stack = [], []          # stack of ("config", path) / ("edit", name)
    for i, line in enumerate(raw.replace("\r\n", "\n").split("\n"), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("config "):
            stack.append(("config", s[7:].strip()))
        elif s.startswith("edit "):
            stack.append(("edit", s[5:].strip().strip('"')))
        elif s == "next":
            if stack and stack[-1][0] == "edit":
                stack.pop()
        elif s == "end":
            while stack and stack[-1][0] == "edit":
                stack.pop()
            if stack:
                stack.pop()
        elif s.startswith(("set ", "unset ")):
            parts, skip = [], False
            for kind, name in stack:
                if kind == "config" and name in WRAPPERS:
                    skip = name == "vdom"    # drop the 'edit <vdom>' that follows 'config vdom'
                    continue
                if kind == "edit" and skip:
                    skip = False
                    continue
                parts.append(name if kind == "config" else f"[{name}]")
            out.append((f"{' '.join(parts)}: {s}", i))
    return out


def _entries(e, table: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for t, _ in e.ctx.find(rf"^{re.escape(table)} \[[^\]]+\]: "):
        name = t[len(table) + 2:t.index("]:")]
        out.setdefault(name, []).append(t.split(": ", 1)[1])
    return out


def _g(key: str) -> str:
    return rf"^system global: set {key} "


def default(key: str, table: str, ok_rx: str, default_ok: bool, need: str):
    """Setting in a single table; when absent, the FortiOS default decides."""
    def f(e):
        hit = e.ctx.find(rf"^{re.escape(table)}: set {key} ")
        if not hit:
            return (PASS if default_ok else FAIL, f"{key} not set; the default {'meets' if default_ok else 'does not meet'} {need}", [])
        val = hit[0][0].split(f"set {key} ", 1)[1]
        return (PASS, hit[0][0], hit[:1]) if re.fullmatch(ok_rx, val.strip(), re.I) else (FAIL, f"{hit[0][0]} ({need})", hit[:1])
    return f


def _policies(e) -> dict[str, list[str]]:
    return _entries(e, "firewall policy")


def _accept(e):
    return {k: v for k, v in _policies(e).items() if "set action accept" in v and "set status disable" not in v}


def _policy_field(field: str, label: str):
    def f(e):
        pol = _accept(e)
        if not pol:
            return (NA, "No accept policies", [])
        bad = [k for k, v in pol.items() if not any(x.startswith(f"set {field} ") for x in v)]
        return (FAIL, f"{len(bad)} of {len(pol)} accept polic(ies) without {label}: " + ", ".join(bad[:8]), []) if bad else \
            (PASS, f"All accept policies have {label}", [])
    return f


def _service_all(e):
    pol = _accept(e)
    bad = [k for k, v in pol.items() if any(re.match(r'set service .*"ALL"', x) for x in v)]
    return (NA, "No accept policies", []) if not pol else (FAIL, f"Policies with service ALL: " + ", ".join(bad[:8]), []) if bad else (PASS, "No policy uses service ALL", [])


def _logging(e):
    pol = _policies(e)
    bad = [k for k, v in pol.items() if "set logtraffic disable" in v]
    return (NA, "No firewall policies", []) if not pol else (FAIL, "Policies with logging disabled: " + ", ".join(bad[:8]), []) if bad else (PASS, "Logging enabled on all policies", [])


def _tor_block(e):
    names = ("Tor-Exit.Node", "Tor-Relay.Node", "Censys-Scanner", "Shodan-Scanner", "Botnet-C&C.Server", "Phishing-Phishing.Server", "Proxy-Proxy.Server",
             "Spam-Spamming.Server")
    for k, v in _policies(e).items():
        if "set action accept" not in v and any(x.startswith("set internet-service-src-name") and any(n in x for n in names) for x in v):
            return (PASS, f"Policy {k} blocks malicious internet-service sources", [])
    return (FAIL, "No policy denies Tor, scanner or malicious-server internet services", [])


def _no_default_admin(e):
    admins = _entries(e, "system admin")
    return (NA, "No administrator accounts in the file", []) if not admins else (FAIL, "Default 'admin' account exists", []) if "admin" in admins else \
        (PASS, "No account named 'admin'", [])


def _trusthosts(e):
    admins = _entries(e, "system admin")
    bad = [a for a, v in admins.items() if not any(x.startswith("set trusthost") for x in v)]
    return (NA, "No administrator accounts in the file", []) if not admins else (FAIL, "Admins without trusted hosts: " + ", ".join(bad), []) if bad else \
        (PASS, "Every admin has trusted hosts", [])


def _wan_mgmt(e):
    ifs = _entries(e, "system interface")
    wan = {k: v for k, v in ifs.items() if "set role wan" in v}
    if not wan:
        return (MANUAL, "No interface has role wan; identify WAN ports manually", [])
    bad = [k for k, v in wan.items() if any(re.match(r"set allowaccess .*\b(https?|ssh|telnet|snmp|fgfm|radius-acct)\b", x) for x in v)]
    return (FAIL, "Management services on WAN port(s): " + ", ".join(bad), []) if bad else (PASS, "No management services on WAN ports", [])


def _intrazone(e):
    zones = _entries(e, "system zone")
    bad = [z for z, v in zones.items() if "set intrazone allow" in v]
    return (NA, "No zones", []) if not zones else (FAIL, "Zones allowing intra-zone traffic: " + ", ".join(bad), []) if bad else (PASS, "Intra-zone traffic denied", [])


def _admin_ports(e):
    p = e.ctx.first(r"^system global: set admin-port (\d+)")
    sp = e.ctx.first(r"^system global: set admin-sport (\d+)")
    bad = []
    if not p or p.group(1) == "80":
        bad.append("HTTP admin port is 80")
    if not sp or sp.group(1) == "443":
        bad.append("HTTPS admin port is 443")
    return (FAIL, "; ".join(bad), []) if bad else (PASS, "Admin ports changed from defaults", [])


def _ha(check):
    return custom(lambda e: check(e) if e.ctx.has(r"^system ha: set mode (a-p|a-a)") else (NA, "High availability is not configured", []))


def _sslvpn_cert(e):
    c = e.ctx.first(r"^vpn ssl settings: set servercert \"?([^\"]+)")
    return (FAIL, "SSL-VPN uses the factory certificate", []) if not c or c.group(1).startswith("Fortinet_Factory") else (PASS, f"SSL-VPN certificate: {c.group(1)}", [])


SSLVPN = r"^vpn ssl settings: set (source-interface|status enable)"
CHECKS = {
    "1.1": custom(lambda e: (PASS, e.ctx.find(r"^system dns: set primary ")[0][0], []) if e.ctx.has(r"^system dns: set primary ")
                  else (MANUAL, "DNS servers are the FortiGuard defaults; confirm they are appropriate", [])),
    "1.2": custom(_intrazone),
    "1.3": custom(_wan_mgmt),
    "2.1.1": present(_g("pre-login-banner") + "enable", "pre-login-banner enable"),
    "2.1.2": present(_g("post-login-banner") + "enable", "post-login-banner enable"),
    "2.1.3": custom(lambda e: (PASS, e.ctx.find(_g("timezone"))[0][0], []) if e.ctx.has(_g("timezone")) else (MANUAL, "Time zone is the default; confirm it is correct", [])),
    "2.1.4": custom(lambda e: (FAIL, "NTP synchronisation is disabled", []) if e.ctx.has(r"^system ntp: set ntpsync disable") else (PASS, "NTP synchronisation enabled (default)", [])),
    "2.1.5": present(_g("hostname")),
    "2.1.6": manual("Confirm the firmware is the latest recommended release for the model."),
    "2.1.7": all_of(present(r"^system auto-install: set auto-install-config disable"), present(r"^system auto-install: set auto-install-image disable")),
    "2.1.8": present(_g("ssl-static-key-ciphers") + "disable", "ssl-static-key-ciphers disable"),
    "2.1.9": custom(default("strong-crypto", "system global", "enable", True, "strong-crypto enable")),
    "2.1.10": present(_g("admin-https-ssl-versions") + r"tlsv1-3\s*$", "admin-https-ssl-versions tlsv1-3"),
    "2.1.11": custom(default("gui-cdn-usage", "system global", "enable", True, "gui-cdn-usage enable")),
    "2.1.12": present(_g("log-single-cpu-high") + "enable", "log-single-cpu-high enable"),
    "2.1.13": custom(default("gui-display-hostname", "system global", "disable", True, "gui-display-hostname disable")),
    "2.2.1": all_of(present(r"^system password-policy: set status enable"), number(r"^system password-policy: set minimum-length (\d+)", lambda v: v >= 14, "14 or more")),
    "2.2.2": custom(lambda e: (lambda t: (PASS, "Lockout after 3 or fewer attempts" + (" (default)" if t is None else ""), []) if t is None or int(t.group(1)) <= 3
                    else (FAIL, f"admin-lockout-threshold {t.group(1)}", []))(e.ctx.first(r"^system global: set admin-lockout-threshold (\d+)"))),
    "2.3.1": custom(lambda e: (FAIL, "SNMPv1/v2c communities are configured", e.ctx.find(r"^system snmp community \[")[:2]) if e.ctx.has(r"^system snmp community \[")
                    else (PASS, "No SNMPv1/v2c communities", [])),
    "2.3.2": manual("Confirm each SNMPv3 user lists only trusted notify hosts."),
    "2.3.3": custom(lambda e: (lambda users: (NA, "No SNMPv3 users", []) if not users else (lambda bad: (FAIL, "SNMPv3 users allowing queries: " + ", ".join(bad), [])
                    if bad else (PASS, "SNMPv3 queries disabled", []))([u for u, v in users.items() if "set queries disable" not in v]))(_entries(e, "system snmp user"))),
    "2.3.4": present(r"^system snmp sysinfo: set trap-free-memory-threshold \d+", "trap-free-memory-threshold"),
    "2.4.1": custom(_no_default_admin),
    "2.4.2": custom(_trusthosts),
    "2.4.3": manual("Confirm each administrator has the access profile matching their role."),
    "2.4.4": number(_g("admintimeout") + r"(\d+)", lambda v: v <= 5, "5 minutes or less", missing=PASS, default_note="; the default is 5"),
    "2.4.5": rules("FGT-001"),
    "2.4.6": present(r"^firewall local-in-policy \[", "local-in policies"),
    "2.4.7": custom(_admin_ports),
    "2.4.8": present(r"^firewall local-in-policy \[[^\]]+\]: set virtual-patch enable", "local-in virtual patching"),
    "2.5.1": present(r"^system ha: set mode (a-p|a-a)", "HA mode a-p or a-a"),
    "2.5.2": _ha(present(r"^system ha: set monitor ", "HA monitored interfaces")),
    "2.5.3": _ha(present(r"^system ha: set ha-mgmt-status enable", "reserved HA management interface")),
    "2.5.4": _ha(present(r"^system ha: set group-id \d+", "HA group-id")),
    "3.1": manual("Review policy hit counts and remove unused policies."),
    "3.2": custom(_service_all),
    "3.3": custom(_tor_block),
    "3.4": custom(_logging),
    "4.1.1": present(r"^ips sensor \[[^\]]+\]: set scan-botnet-connections block", "IPS botnet scanning set to block"),
    "4.1.2": custom(_policy_field("ips-sensor", "an IPS sensor")),
    "4.2.1": custom(lambda e: (FAIL, "Scheduled updates are disabled or not automatic", e.ctx.find(r"^system autoupdate schedule: set (status disable|frequency (?!automatic))"))
                    if e.ctx.has(r"^system autoupdate schedule: set (status disable|frequency (?!automatic))") else (PASS, "Automatic scheduled updates (default)", [])),
    "4.2.2": custom(_policy_field("av-profile", "an antivirus profile")),
    "4.2.3": present(r"^antivirus profile .*: set outbreak-prevention block", "outbreak-prevention block"),
    "4.2.4": absent(r"^antivirus settings: set machine-learning-detection disable", "machine-learning-detection disable"),
    "4.2.5": present(r"^antivirus settings: set grayware enable"),
    "4.2.6": manual("Confirm inline FortiGuard AI-based sandbox scanning is enabled in antivirus profiles."),
    "4.2.7": manual("Confirm content disarm and reconstruction for proxy-mode profiles."),
    "4.3.1": present(r"^dnsfilter profile \[[^\]]+\]: set block-botnet enable", "DNS filter botnet blocking"),
    "4.3.2": present(r"^dnsfilter profile \[[^\]]+\]: set log-all-domain enable", "DNS filter log-all-domain"),
    "4.3.3": custom(_policy_field("dnsfilter-profile", "a DNS filter profile")),
    "4.4.1": present(r"^webfilter profile \[", "web filtering profile"),
    "4.5.1": manual("Confirm P2P and Proxy categories are blocked in application control."),
    "4.5.2": present(r"^application list \[[^\]]+\]: set enforce-default-app-port enable", "enforce-default-app-port"),
    "4.5.3": manual("Confirm application control logs all categories."),
    "4.5.4": custom(_policy_field("application-list", "an application control profile")),
    "5.1.1": present(r"^system automation-action \[[^\]]+\]: set action-type quarantine", "quarantine automation action"),
    "5.2.1.1": manual("Confirm the Security Fabric is configured."),
    "6.1.1": when(SSLVPN, custom(_sslvpn_cert), "SSL-VPN is not configured"),
    "6.1.2": when(SSLVPN, all_of(present(r"^vpn ssl settings: set ssl-min-proto-ver tls1-[23]", "ssl-min-proto-ver tls1-2"),
                                 custom(default("algorithm", "vpn ssl settings", "high", False, "algorithm high"))), "SSL-VPN is not configured"),
    "7.1.1": absent(r"^log eventfilter: set event disable", "event logging disabled"),
    "7.2.1": present(r"^log (syslogd\d?|fortianalyzer\d?|fortianalyzer-cloud) setting: set status enable", "central log destination"),
    "7.3.1": when(r"^log fortianalyzer\d? setting: set status enable", all_of(present(r"^log fortianalyzer\d? setting: set reliable enable"),
                  custom(default("enc-algorithm", "log fortianalyzer setting", "high", True, "enc-algorithm high"))), "FortiAnalyzer logging is not enabled"),
    "7.3.2": when(r"^log syslogd\d? setting: set status enable", all_of(present(r"^log syslogd\d? setting: set (mode reliable|reliable enable)", "reliable syslog"),
                  present(r"^log syslogd\d? setting: set enc-algorithm high", "enc-algorithm high")), "Syslog is not enabled"),
    "7.3.3": when(r"^log syslogd\d? setting: set status enable", present(r"^log syslogd\d? setting: set enc-algorithm high", "enc-algorithm high"), "Syslog is not enabled"),
}



def _checks70():
    idx = json.loads((Path(__file__).parent / "data" / "fgt70.json").read_text())["recommendations"]
    m = MAP70_TO_74
    out = {}
    for rid, _, _ in idx:
        key = m.get(rid, rid)
        if rid == "2.4.1":
            out[rid] = manual("Confirm the default admin password has been changed (try logging in as admin with a blank password from a test host).")
        elif key in CHECKS:
            out[rid] = CHECKS[key]
    return out


def _ctx(parsed):
    return Ctx(parsed.raw, fortios_statements(parsed.raw))


def _ver(f):
    m = re.search(r"(\d+)\.(\d+)", str(f.get("os_version") or ""))
    return (int(m.group(1)), int(m.group(2))) if m else None


MAP70_TO_74: dict[str, str] = {}
BENCHMARKS: list = []


def _init():
    global MAP70_TO_74, BENCHMARKS
    MAP70_TO_74 = json.loads((Path(__file__).parent / "data" / "fgt70_to_74.json").read_text())
    BENCHMARKS = [("fgt74", FORTIGATE, CHECKS, lambda f: (_ver(f) or (7, 4)) >= (7, 4), _ctx),
                  ("fgt70", FORTIGATE, _checks70(), lambda f: (_ver(f) or (7, 4)) < (7, 4), _ctx)]


_init()
