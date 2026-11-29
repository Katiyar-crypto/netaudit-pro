"""CIS Palo Alto Firewall 11 (v1.2.1) and 10 (v1.3.0) Benchmark checks, over set statements (XML is converted first)."""
from __future__ import annotations

import re

from ..packs.base import Ctx, panos_rules, panos_statements
from .engine import FAIL, MANUAL, NA, PASS, absent, all_of, custom, manual, number, present, rules, when

PANOS = "Palo Alto PAN-OS"
N = r'(?:"[^"]*"|[^\s"]+)'          # a PAN-OS name: quoted when it holds spaces
V = rf"(?:vsys \S+ |shared |device-group {N} )?"


def _allow_rules(e):
    return {n: r for n, r in panos_rules(e.ctx).items() if r.get("action", [""])[0] == "allow" and r.get("disabled", [""])[0] != "yes"}


def _groups(e) -> dict[str, set[str]]:
    """Security profile groups and the profile types they contain."""
    out: dict[str, set[str]] = {}
    for t, _ in e.ctx.find(rf"^set {V}profile-group ({N}) (virus|spyware|vulnerability|url-filtering|file-blocking|wildfire-analysis|data-filtering) "):
        p = t.split()
        i = p.index("profile-group")
        out.setdefault(p[i + 1].strip('"'), set()).add(p[i + 2])
    return out


def _profile_on_all(kind: str, label: str):
    def f(e):
        rules_ = _allow_rules(e)
        if not rules_:
            return (NA, "No allow rules", [])
        groups = _groups(e)
        bad = []
        for name, r in rules_.items():
            ps = r.get("profile-setting", [])
            kinds = set()
            for v in ps:
                parts = v.split()
                if parts[:1] == ["group"] and len(parts) > 1:
                    kinds |= groups.get(parts[1].strip('"'), set())
                elif parts[:1] == ["profiles"] and len(parts) > 1:
                    kinds.add(parts[1])
            if kind not in kinds:
                bad.append(name)
        return (FAIL, f"{len(bad)} of {len(rules_)} allow rule(s) without a {label} profile: " + ", ".join(bad[:6]), []) if bad else \
            (PASS, f"Every allow rule has a {label} profile", [])
    return f


def _complexity(field: str, ok, need: str):
    return number(rf"^set mgt-config password-complexity {field} (\d+)", ok, need)


def _mgmt_profiles_permitted(e):
    profiles = list(dict.fromkeys(e.ctx.values(rf"^set {V}network profiles interface-management-profile ({N}) (ssh|https|snmp) yes")))
    if not profiles:
        return (NA, "No interface management profile enables SSH, HTTPS or SNMP", [])
    bad = [p for p in profiles if not e.ctx.has(rf"^set {V}network profiles interface-management-profile {re.escape(p)} permitted-ip ")]
    return (FAIL, "Profiles without permitted IPs: " + ", ".join(bad), []) if bad else (PASS, "Management profiles restrict permitted IPs", [])


def _auth_lockout(e):
    profs = list(dict.fromkeys(e.ctx.values(rf"^set {V}authentication-profile ({N})")))
    if not profs:
        return (NA, "No authentication profiles", [])
    bad = []
    for p in profs:
        fa = e.ctx.first(rf"authentication-profile {re.escape(p)} lockout failed-attempts (\d+)")
        lt = e.ctx.first(rf"authentication-profile {re.escape(p)} lockout lockout-time (\d+)")
        if not fa or int(fa.group(1)) == 0 or not lt or int(lt.group(1)) == 0:
            bad.append(p)
    return (FAIL, "Profiles without lockout: " + ", ".join(bad), []) if bad else (PASS, "Authentication profiles lock out after failed attempts", [])


def _service_any(e):
    rules_ = _allow_rules(e)
    bad = [n for n, r in rules_.items() if "any" in r.get("service", ["any"])]
    return (NA, "No allow rules", []) if not rules_ else (FAIL, f"{len(bad)} allow rule(s) with service any: " + ", ".join(bad[:6]), []) if bad else \
        (PASS, "No allow rule uses service any", [])


def _malicious_ip_rule(e):
    lists = ("panw-highrisk-ip-list", "panw-known-ip-list", "panw-bulletproof-ip-list", "panw-highrisk-ip", "panw-torexit-ip-list")
    for name, r in panos_rules(e.ctx).items():
        if r.get("action", [""])[0] in ("deny", "drop", "reset-client", "reset-server", "reset-both") and \
                any(x in lists for x in r.get("destination", []) + r.get("source", [])):
            return (PASS, f'Rule "{name}" blocks Palo Alto threat-intelligence IP lists', [])
    return (FAIL, "No security rule denies Palo Alto known-malicious / high-risk IP lists", [])


def _default_rules_logged(e):
    ok = {r for r in ("interzone-default", "intrazone-default")
          if e.ctx.has(rf"^set {V}rulebase default-security-rules rules {r} log-end yes")}
    missing = {"interzone-default", "intrazone-default"} - ok
    return (FAIL, "Default rule(s) without log at session end: " + ", ".join(sorted(missing)), []) if missing else (PASS, "Default rules log at session end", [])


def _ha(rx, need):
    return when(r"^set deviceconfig high-availability enabled yes", present(r"^set deviceconfig high-availability " + rx, need), "High availability is not enabled")


USERID = rf"(user-id-collector|enable-user-identification yes|user-id-agent)"
CHECKS = {
    "1.1.1.1": all_of(present(rf"^set {V}log-settings syslog {N} server {N} server ", "syslog server profile"),
                      present(rf"^set {V}log-settings system match-list {N} send-syslog ", "system logs forwarded to syslog")),
    "1.1.1.2": present(rf"^set {V}log-settings snmptrap {N} version v3 ", "SNMPv3 trap profile"),
    "1.1.2": present(r"^set deviceconfig system login-banner "),
    "1.1.3": present(r"^set deviceconfig setting management enable-log-high-dp-load yes"),
    "1.2.1": rules("PANOS-003"),
    "1.2.2": custom(_mgmt_profiles_permitted),
    "1.2.3": rules("PANOS-001"),
    "1.2.4": rules("PANOS-002"),
    "1.2.5": manual("Confirm the management web interface uses a valid certificate from a trusted CA."),
    "1.3.1": present(r"^set mgt-config password-complexity enabled yes"),
    "1.3.2": _complexity("minimum-length", lambda v: v >= 12, "12 or more"),
    "1.3.3": _complexity("minimum-uppercase-letters", lambda v: v >= 1, "1 or more"),
    "1.3.4": _complexity("minimum-lowercase-letters", lambda v: v >= 1, "1 or more"),
    "1.3.5": _complexity("minimum-numeric-letters", lambda v: v >= 1, "1 or more"),
    "1.3.6": _complexity("minimum-special-characters", lambda v: v >= 1, "1 or more"),
    "1.3.7": number(r"^set mgt-config password-complexity password-change expiration-period (\d+)", lambda v: 0 < v <= 90, "90 days or less"),
    "1.3.8": _complexity("new-password-differs-by-characters", lambda v: v >= 3, "3 or more"),
    "1.3.9": _complexity("password-history-count", lambda v: v >= 24, "24 or more"),
    "1.3.10": absent(rf"^set mgt-config password-profile {N}", "password profiles"),
    "1.4.1": rules("PANOS-014"),
    "1.4.2": custom(_auth_lockout),
    "1.5.1": when(r"^set deviceconfig system snmp-setting ", all_of(present(r"^set deviceconfig system snmp-setting access-setting version v3\b"),
                                                                    absent(r"^set deviceconfig system snmp-setting access-setting version v2c\b")),
                  "SNMP polling is not configured"),
    "1.6.1": present(r"^set deviceconfig system server-verification yes"),
    "1.6.2": all_of(present(r"^set deviceconfig system ntp-servers primary-ntp-server ntp-server-address "),
                    present(r"^set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address ")),
    "1.6.3": manual("Confirm the GlobalProtect/remote-access VPN certificate is valid and trusted."),
    "1.7.1": manual("Consider post-quantum IKEv2 settings where peers support them."),
    "2.1": when(USERID, manual("Check traffic logs: user traffic from trusted zones should show a username."), "User-ID is not configured"),
    "2.2": absent(r"user-id-collector setting enable-probing yes", "WMI probing"),
    "2.3": when(r"enable-user-identification yes", manual("Confirm User-ID is enabled only on internal, trusted zones."), "User-ID is not enabled on any zone"),
    "2.4": when(USERID, present(r"user-id-collector include-exclude-network ", "include/exclude networks"), "User-ID is not configured"),
    "2.5": when(USERID, manual("Confirm the User-ID agent service account has minimal permissions."), "User-ID is not configured"),
    "2.6": when(USERID, manual("Confirm the User-ID service account cannot log on interactively."), "User-ID is not configured"),
    "2.7": when(USERID, manual("Confirm remote access for the User-ID service account is forbidden."), "User-ID is not configured"),
    "2.8": when(USERID, manual("Confirm security policy stops User-ID agent traffic to untrusted zones."), "User-ID is not configured"),
    "3.1": _ha(r"group \S* ?state-synchronization enabled yes|group state-synchronization enabled yes", "session synchronisation"),
    "3.2": _ha(r"group \S* ?monitoring (link-monitoring|path-monitoring) enabled yes|group monitoring (link|path)-monitoring enabled yes", "link or path monitoring"),
    "3.3": _ha(r".*passive-link-state auto", "passive link state auto"),
    "4.1": present(r"^set deviceconfig system update-schedule anti-virus recurring hourly action download-and-install", "hourly antivirus download-and-install"),
    "4.2": present(r"^set deviceconfig system update-schedule threats recurring (daily|hourly|every-30-mins) action download-and-install",
                   "daily or more frequent threat download-and-install"),
    "5.1": manual("Confirm WildFire file size limits are at their maximum."),
    "5.2": custom(_profile_on_all("wildfire-analysis", "WildFire analysis")),
    "5.3": present(r"^set deviceconfig setting ssl-decrypt allow-forward-decrypted-content yes"),
    "5.4": absent(r"^set deviceconfig setting wildfire session-info-select exclude-\S+ yes", "excluded WildFire session information"),
    "5.5": manual("Confirm log forwarding raises alerts for WildFire malicious verdicts."),
    "5.6": present(r"^set deviceconfig system update-schedule wildfire recurring real-time", "real-time WildFire updates"),
    "5.7": manual("Choose the WildFire cloud region that meets data-residency requirements."),
    "5.8": manual("Confirm Inline Cloud Analysis is enabled in WildFire profiles where licensed."),
    "6.1": manual("Review antivirus decoder actions (reset-both except imap/pop3)."),
    "6.2": custom(_profile_on_all("virus", "antivirus")),
    "6.3": manual("Review anti-spyware profile actions per severity."),
    "6.4": manual("Review DNS sinkhole settings in anti-spyware profiles."),
    "6.5": custom(_profile_on_all("spyware", "anti-spyware")),
    "6.6": manual("Review vulnerability protection actions for critical and high severities."),
    "6.7": custom(_profile_on_all("vulnerability", "vulnerability protection")),
    "6.8": manual("Confirm PAN-DB URL filtering is the URL database in use."),
    "6.9": manual("Review URL filtering category actions."),
    "6.10": manual("Confirm URL filtering logs every URL (no 'allow' without logging)."),
    "6.11": manual("Confirm HTTP header logging options are enabled."),
    "6.12": custom(_profile_on_all("url-filtering", "URL filtering")),
    "6.13": manual("Review data filtering thresholds for card and ID numbers."),
    "6.14": custom(_profile_on_all("data-filtering", "data filtering")),
    "6.15": present(rf"^set {V}network profiles zone-protection-profile {N} flood tcp-syn (enable yes|syn-cookies)", "zone protection with SYN cookies"),
    "6.16": manual("Review flood protection thresholds in zone protection profiles."),
    "6.17": rules("PANOS-017"),
    "6.18": manual("Review packet-based attack protection (discard options) in zone protection profiles."),
    "6.19": manual("Review user credential submission actions in URL filtering."),
    "6.20": manual("Review WildFire inline ML actions in antivirus profiles."),
    "6.21": manual("Review WildFire inline ML file types in antivirus profiles."),
    "6.22": manual("Review inline cloud analysis in vulnerability profiles (Advanced Threat Prevention)."),
    "6.23": manual("Review cloud inline categorisation in URL filtering profiles."),
    "6.24": manual("Review inline cloud analysis in anti-spyware profiles."),
    "6.25": manual("Review DNS policies in anti-spyware profiles (DNS Security)."),
    "7.1": manual("Confirm rules from untrusted to trusted zones specify applications."),
    "7.2": custom(_service_any),
    "7.3": custom(_malicious_ip_rule),
    "7.4": custom(_default_rules_logged),
    "8.1": custom(lambda e: _decrypt_rule(e)),
    "8.2": manual("Confirm SSL inbound inspection for servers receiving untrusted SSL traffic."),
    "8.3": manual("Confirm the decryption certificate is trusted by clients."),
}


def _decrypt_rule(e):
    """An enabled SSL forward-proxy decryption rule whose action is decrypt (names may be quoted and hold spaces)."""
    rules: dict[str, dict] = {}
    for t, n in e.ctx.find(rf"^set {V}rulebase decryption rules {N} "):
        m = re.match(rf"^set {V}rulebase decryption rules ({N}) (\S+)(?: (.*))?$", t)
        if m:
            r = rules.setdefault(m.group(1).strip('"'), {"_line": n})
            r[m.group(2)] = (m.group(3) or "").strip()
    for name, r in rules.items():
        if r.get("type", "").startswith("ssl-forward-proxy") and r.get("action") == "decrypt" and r.get("disabled") != "yes":
            return (PASS, f"Decryption rule '{name}' decrypts forward-proxy traffic", [])
    if rules:
        return (FAIL, "Decryption rules exist but none is an enabled ssl-forward-proxy rule with action decrypt", [])
    return (FAIL, "Not configured: SSL forward proxy decryption rule", [])


def _ver(f):
    m = re.search(r"(\d+)\.", str(f.get("os_version") or ""))
    return int(m.group(1)) if m else None


def _ctx(parsed):
    return Ctx(parsed.raw, panos_statements(parsed.raw))


def _checks10():
    import json
    from pathlib import Path
    ids = {r[0] for r in json.loads((Path(__file__).parent / "data" / "panos10.json").read_text())["recommendations"]}
    return {k: v for k, v in CHECKS.items() if k in ids}


BENCHMARKS = [("panos11", PANOS, CHECKS, lambda f: (_ver(f) or 11) >= 11, _ctx),
              ("panos10", PANOS, _checks10(), lambda f: _ver(f) == 10, _ctx)]
