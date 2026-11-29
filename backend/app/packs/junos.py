"""Juniper Junos OS (MX, EX, QFX, SRX) checks.

Accepts 'show configuration' (hierarchical) or 'show configuration | display set'. Hierarchical files are converted
to set statements; evidence keeps the source line. Requirements follow the Juniper hardening guidance and the DISA
Juniper router/SRX NDM STIGs (NetAudit's wording).
"""
from __future__ import annotations

import re

from .base import Ctx, Pack, Rule, junos_statements

JUNOS = "Juniper Junos"


def _missing(text):
    return [(text, None)]


def c_service(name):
    def check(ctx):
        return ctx.find(rf"^set system services {name}(\s|$)")
    return check


def c_jweb_http(ctx):
    return ctx.find(r"^set system services web-management http(\s|$)")


def c_root_login(ctx):
    if not ctx.has(r"^set system services ssh(\s|$)"):
        return []
    allow = ctx.find(r"^set system services ssh root-login (allow|deny-password)\b")
    if allow:
        return allow
    return [] if ctx.has(r"^set system services ssh root-login deny\s*$") else _missing("set system services ssh root-login deny is not configured")


def c_sshv1(ctx):
    return ctx.find(r"^set system services ssh protocol-version v1\b")


def c_community(ctx):
    return ctx.find(r"^set snmp community\s+\S+")


def c_syslog(ctx):
    return [] if ctx.has(r"^set system syslog host\s+") else _missing("No 'system syslog host' is configured")


def c_ntp(ctx):
    return [] if ctx.has(r"^set system ntp server\s+") else _missing("No 'system ntp server' is configured")


def c_ntp_auth(ctx):
    servers = {}
    for t, n in ctx.find(r"^set system ntp server\s+(\S+)"):
        servers.setdefault(t.split()[4], [(t, n), False])
        if re.search(r"\bkey\s+\d+", t):
            servers[t.split()[4]][1] = True
    out = [] if ctx.has(r"^set system ntp trusted-key\s+") else [("No 'system ntp trusted-key' is configured", None)]
    return out + [v[0] for v in servers.values() if not v[1]]


def c_banner(ctx):
    return [] if ctx.has(r"^set system login (message|announcement)\s+") else _missing("No 'system login message' banner is configured")


BUILTIN_CLASSES = {"super-user", "operator", "read-only", "unauthorized"}


def c_idle(ctx):
    timeouts = {}
    for t, _ in ctx.find(r"^set system login class\s+(\S+)\s+idle-timeout\s+(\d+)"):
        p = t.split()
        timeouts[p[4]] = int(p[6])
    out = []
    for t, n in ctx.find(r"^set system login user\s+\S+\s+class\s+(\S+)"):
        cls = t.split()[-1]
        if cls in BUILTIN_CLASSES or timeouts.get(cls, 0) == 0 or timeouts.get(cls, 0) > 10:
            out.append((t, n))
    return out


def c_lo0_filter(ctx):
    if ctx.has(r"^set interfaces lo0 unit \d+ family inet filter input(-list)?\s+"):
        return []
    return _missing("No firewall filter is applied inbound on lo0 (family inet) to protect the routing engine")


def c_aaa(ctx):
    order = ctx.find(r"^set system authentication-order\s+")
    if any(re.search(r"\b(tacplus|radius)\b", t) for t, _ in order):
        return []
    return order or _missing("No 'system authentication-order' with tacplus or radius is configured")


def c_hash(ctx):
    out = ctx.find(r"^set system login password format (md5|sha1|des)\b")
    out += ctx.find(r'encrypted-password\s+"?\$1\$')
    return out


def c_pw_length(ctx):
    m = ctx.find(r"^set system login password minimum-length\s+(\d+)")
    if not m:
        return _missing("No minimum password length is configured (system login password minimum-length)")
    return [x for x in m if int(x[0].split()[-1]) < 12]


def _policies(ctx: Ctx) -> dict:
    pols: dict = {}
    rx = re.compile(r"^set security policies (from-zone (\S+) to-zone (\S+)|global) policy (\S+) (.*)$")
    for t, n in ctx.stmts:
        m = rx.match(t)
        if not m:
            continue
        key = (m.group(1), m.group(4))
        p = pols.setdefault(key, {"_line": n, "_label": f"policy {m.group(4)} ({m.group(1)})", "src": set(), "dst": set(), "app": set(),
                                  "permit": False, "log": False, "inactive": False})
        rest = m.group(5)
        mm = re.match(r"match (source-address|destination-address|application) (\S+)", rest)
        if mm:
            p[{"source-address": "src", "destination-address": "dst", "application": "app"}[mm.group(1)]].add(mm.group(2))
        if rest.startswith("then permit"):
            p["permit"] = True
        if rest.startswith("then log"):
            p["log"] = True
    return pols


def c_policy_any(ctx):
    return [(p["_label"] + ": match source-address any destination-address any application any then permit", p["_line"])
            for p in _policies(ctx).values() if p["permit"] and "any" in p["src"] and "any" in p["dst"] and "any" in p["app"]]


def c_policy_log(ctx):
    return [(p["_label"] + ": then permit without 'then log'", p["_line"]) for p in _policies(ctx).values() if p["permit"] and not p["log"]]


def c_bgp(ctx):
    if ctx.has(r"^set protocols bgp (authentication-key|authentication-key-chain|authentication-algorithm)\b"):
        return []
    groups = {}
    for t, n in ctx.find(r"^set protocols bgp group\s+(\S+)"):
        g = t.split()[4]
        groups.setdefault(g, [(f"set protocols bgp group {g}", n), False])
        if re.search(r"\b(authentication-key|authentication-key-chain)\b", t):
            groups[g][1] = True
    return [v[0] for v in groups.values() if not v[1]]


def c_ospf(ctx):
    ifaces = ctx.find(r"^set protocols ospf3? area \S+ interface \S+")
    if not ifaces:
        return []
    authed = {" ".join(t.split()[:7]) for t, _ in ctx.find(r"^set protocols ospf3? area \S+ interface \S+ authentication\b")}
    passive = {" ".join(t.split()[:7]) for t, _ in ctx.find(r"^set protocols ospf3? area \S+ interface \S+ passive\b")}
    seen, out = set(), []
    for t, n in ifaces:
        key = " ".join(t.split()[:7])
        if key not in authed | passive and key not in seen and not t.split()[6].startswith("lo0"):
            seen.add(key)
            out.append((key, n))
    return out


def c_redirects(ctx):
    return [] if ctx.has(r"^set system no-redirects\s*$") else _missing("set system no-redirects is not configured")


def c_ports(ctx):
    out = []
    if not ctx.has(r"^set system ports auxiliary (disable|insecure)\b"):
        out.append(("set system ports auxiliary disable is not configured", None))
    if not ctx.has(r"^set system ports console log-out-on-disconnect\b"):
        out.append(("set system ports console log-out-on-disconnect is not configured", None))
    return out


def _doc(ctx: Ctx) -> dict:
    ifaces: dict[str, dict] = {}
    for t, _ in ctx.find(r"^set interfaces \S+"):
        p = t.split()
        name = p[2] + (f".{p[4]}" if len(p) > 4 and p[3] == "unit" else "")
        row = ifaces.setdefault(name, {"name": name, "description": "", "address": "", "vrf": "", "status": "", "switchport": "", "acl_in": "", "acl_out": ""})
        m = re.search(r"\bdescription (.+)$", t)
        if m:
            row["description"] = m.group(1).strip('"')
        m = re.search(r"family inet6? address (\S+)", t)
        if m:
            row["address"] = (row["address"] + " " + m.group(1)).strip()
        m = re.search(r"family inet6? filter input (\S+)", t)
        if m:
            row["acl_in"] = m.group(1)
        m = re.search(r"family inet6? filter output (\S+)", t)
        if m:
            row["acl_out"] = m.group(1)
        if re.search(r"\s(disable)$", t):
            row["status"] = "disabled"
    users = {}
    for t, _ in ctx.find(r"^set system login user \S+"):
        u = users.setdefault(t.split()[4], {"name": t.split()[4], "privilege": "", "credential": ""})
        m = re.search(r"\bclass (\S+)", t)
        if m:
            u["privilege"] = m.group(1)
        m = re.search(r'encrypted-password "?(\$\d\$|\$\w+\$)', t)
        if m:
            u["credential"] = {"$1$": "MD5 hash", "$5$": "SHA-256 hash", "$6$": "SHA-512 hash"}.get(m.group(1), "hash")
        if "ssh-rsa" in t or "ssh-ed25519" in t or "ssh-ecdsa" in t:
            u["credential"] = (u["credential"] + " + SSH key").strip(" +")
    services = [{"service": t.split()[3], "setting": t} for t, _ in ctx.find(r"^set system services \S+")]
    services = list({s["service"]: s for s in services}.values())
    return {"interfaces": list(ifaces.values()), "users": list(users.values()), "services": services,
            "routing": [{"process": f"bgp group {g}", "networks": "", "neighbors": " ".join(sorted(set(ctx.values(rf"^set protocols bgp group {re.escape(g)} neighbor (\S+)")))),
                         "authentication": "", "passive": ""} for g in dict.fromkeys(ctx.values(r"^set protocols bgp group (\S+)"))]}


def _facts(text: str) -> dict:
    out = {}
    m = re.search(r"(?im)^\s*(?:set\s+)?version\s+\"?([0-9][\w.\-]*)\"?;?\s*$", text) or re.search(r"(?im)^\s*Junos:\s+(\S+)", text)
    if m:
        out["os_version"] = m.group(1)
    m = re.search(r"(?im)^\s*Model:\s+(\S+)", text)
    if m:
        out["model"] = m.group(1)
    m = re.search(r"(?im)^\s*Chassis\s+\S*\s+(\w{8,})\s", text)
    if m:
        out["serial_number"] = m.group(1)
    return out


RULES = [
    Rule("JUNOS-001", "Telnet service enabled", "High", "Management Access", "JUNOS-MGMT-001", "The Telnet service is enabled.",
         "Telnet sends credentials and sessions in clear text.", "Delete the Telnet service and use SSH.", c_service("telnet"),
         fix=("Disable Telnet.", ["delete system services telnet"], True, "Confirm SSH access first.")),
    Rule("JUNOS-002", "FTP service enabled", "High", "Management Access", "JUNOS-MGMT-002", "The FTP service is enabled.",
         "FTP sends credentials and files in clear text.", "Delete the FTP service; use SCP/SFTP over SSH.", c_service("ftp"),
         fix=("Disable FTP.", ["delete system services ftp"], False, None)),
    Rule("JUNOS-003", "J-Web available over HTTP", "High", "Management Access", "JUNOS-MGMT-003", "J-Web is enabled on clear-text HTTP.",
         "Web management credentials can be intercepted.", "Disable HTTP for J-Web; use HTTPS limited to management interfaces, or disable J-Web.",
         c_jweb_http, fix=("Disable J-Web over HTTP.", ["delete system services web-management http"], False, None)),
    Rule("JUNOS-004", "Clear-text XML/NETCONF management enabled", "High", "Management Access", "JUNOS-MGMT-004",
         "The xnm-clear-text service is enabled.", "Automation credentials and configuration are sent in clear text.",
         "Use NETCONF over SSH and delete xnm-clear-text.", c_service("xnm-clear-text"),
         fix=("Disable clear-text XML management.", ["delete system services xnm-clear-text"], False, None)),
    Rule("JUNOS-005", "Root login over SSH not denied", "High", "Management Access", "JUNOS-MGMT-005",
         "Direct root login over SSH is allowed or not explicitly denied.", "The all-powerful root account can be attacked directly and actions are not attributable.",
         "Set 'system services ssh root-login deny'; administrators log in with named accounts.", c_root_login, applies=r"\bssh\b",
         fix=("Deny root SSH login.", ["set system services ssh root-login deny"], True, "Make sure a named super-user account works first.")),
    Rule("JUNOS-006", "SSH protocol version 1 allowed", "High", "Management Access", "JUNOS-MGMT-006", "SSH version 1 is allowed.",
         "SSHv1 has known weaknesses.", "Allow only SSH version 2.", c_sshv1,
         fix=("Allow only SSHv2.", ["delete system services ssh protocol-version v1", "set system services ssh protocol-version v2"], False, None)),
    Rule("JUNOS-007", "SNMP community configured", "Medium", "SNMP", "JUNOS-SNMP-001", "{n} SNMPv1/v2c community statement(s) are configured.",
         "Community strings travel in clear text and give access to device information (or changes, with read-write).",
         "Use SNMPv3 (USM) with SHA authentication and AES privacy; remove communities.", c_community,
         fix=("Replace communities with SNMPv3.", ["delete snmp community <COMMUNITY>",
              "set snmp v3 usm local-engine user <USER> authentication-sha256 authentication-password <AUTH-PASS>",
              "set snmp v3 usm local-engine user <USER> privacy-aes128 privacy-password <PRIV-PASS>"], False, None)),
    Rule("JUNOS-008", "No remote syslog server", "Medium", "Logging", "JUNOS-LOG-001", "No syslog host is configured.",
         "Logs stay on the device and are lost on reboot or tampering.", "Send logs to at least one central syslog server.", c_syslog,
         fix=("Send logs to a syslog server.", ["set system syslog host <SYSLOG-IP> any notice", "set system syslog host <SYSLOG-IP> authorization info",
                                                "set system syslog host <SYSLOG-IP> interactive-commands info"], False, None)),
    Rule("JUNOS-009", "No NTP server configured", "Low", "Time", "JUNOS-TIME-001", "No NTP server is configured.",
         "Inaccurate clocks make log correlation unreliable.", "Configure at least two NTP servers.", c_ntp,
         fix=("Configure NTP.", ["set system ntp server <NTP-IP-1>", "set system ntp server <NTP-IP-2>"], False, None)),
    Rule("JUNOS-010", "NTP sources not authenticated", "Low", "Time", "JUNOS-TIME-002", "NTP authentication is incomplete ({n} item(s)).",
         "A spoofed time source can shift the clock.", "Configure an NTP authentication key, mark it trusted and use it on every server.",
         c_ntp_auth, applies=r"\bntp\b",
         fix=("Authenticate NTP.", ["set system ntp authentication-key 1 type sha256 value <NTP-KEY>", "set system ntp trusted-key 1",
                                    "set system ntp server <NTP-IP> key 1"], False, None)),
    Rule("JUNOS-011", "No login banner", "Low", "Administration", "JUNOS-ADM-001", "No login message is configured.",
         "Users are not warned that access is restricted and monitored.", "Configure 'system login message' with the approved notice.", c_banner,
         fix=("Add a login banner.", ['set system login message "<APPROVED-NOTICE-TEXT>"'], False, None)),
    Rule("JUNOS-012", "Accounts without an idle timeout of 10 minutes or less", "Medium", "Administration", "JUNOS-ADM-002",
         "{n} account(s) use a login class without an idle timeout of 10 minutes or less (built-in classes have none).",
         "Unattended sessions stay open and can be used by someone else.",
         "Assign accounts to custom login classes with 'idle-timeout 10' or less.", c_idle, applies=r"\blogin\b",
         fix=("Create classes with idle timeouts.", ["set system login class ADMIN-10 permissions all", "set system login class ADMIN-10 idle-timeout 10",
                                                     "set system login user <USER> class ADMIN-10"], False, None)),
    Rule("JUNOS-013", "Routing engine not protected by a loopback firewall filter", "High", "Management Access", "JUNOS-MGMT-007",
         "No firewall filter is applied inbound on lo0.", "Management and routing-protocol ports on the routing engine are reachable from any interface.",
         "Apply an inbound filter on lo0 that permits only required management hosts and routing peers.", c_lo0_filter, implementation="partial",
         fix=("Protect the routing engine.", ["set firewall family inet filter PROTECT-RE term MGMT from source-address <MGMT-SUBNET>",
              "set firewall family inet filter PROTECT-RE term MGMT from protocol tcp", "set firewall family inet filter PROTECT-RE term MGMT from destination-port ssh",
              "set firewall family inet filter PROTECT-RE term MGMT then accept", "set firewall family inet filter PROTECT-RE term ROUTING ... (BGP/OSPF peers)",
              "set firewall family inet filter PROTECT-RE term DEFAULT then discard", "set interfaces lo0 unit 0 family inet filter input PROTECT-RE"], True,
              "Build and test the filter with 'commit confirmed'; a missing term cuts off management or routing.")),
    Rule("JUNOS-014", "Administrator logins not using a central AAA server", "Medium", "Authentication", "JUNOS-AUTH-001",
         "Authentication order does not include TACACS+ or RADIUS.", "Accounts are managed per device, without central control or accounting.",
         "Set 'system authentication-order [ tacplus password ]' with configured servers.", c_aaa,
         fix=("Use central AAA.", ["set system tacplus-server <SERVER-IP> secret <KEY>", "set system authentication-order [ tacplus password ]"], True,
              "Test a login with 'commit confirmed' first.")),
    Rule("JUNOS-015", "Weak password hashing", "Medium", "Authentication", "JUNOS-AUTH-002", "{n} password(s) or the password format use MD5/SHA-1/DES.",
         "Weak hashes are quickly cracked if the configuration leaks.", "Use 'system login password format sha512' and re-set affected passwords.",
         c_hash, fix=("Use SHA-512 password hashing.", ["set system login password format sha512", "set system login user <USER> authentication plain-text-password"], False, None)),
    Rule("JUNOS-016", "Password minimum length missing or under 12", "Low", "Authentication", "JUNOS-AUTH-003",
         "The local password policy does not require 12 characters or more.", "Short local passwords are easier to guess.",
         "Set 'system login password minimum-length 12' or more.", c_pw_length,
         fix=("Require longer passwords.", ["set system login password minimum-length 15"], False, None)),
    Rule("JUNOS-017", "Security policy permits any source, destination and application", "High", "Firewall Policy", "JUNOS-POL-001",
         "{n} SRX security polic(ies) permit any source to any destination for any application.",
         "Traffic between these zones is not restricted.", "Limit source, destination and application to what is required.",
         c_policy_any, applies=r"\bsecurity\b.*\bpolicies\b|^\s*policies\s*\{",
         fix=("Narrow the policy to required traffic.", lambda f: [x for e in f.evidence for m in [re.match(r"policy (\S+) \((from-zone \S+ to-zone \S+|global)\)", e)] if m
              for x in (f"set security policies {m.group(2)} policy {m.group(1)} match source-address <ADDRESS-BOOK-ENTRY>",
                        f"delete security policies {m.group(2)} policy {m.group(1)} match source-address any",
                        f"set security policies {m.group(2)} policy {m.group(1)} match application <APPLICATION>",
                        f"delete security policies {m.group(2)} policy {m.group(1)} match application any")], True,
              "Review session logs for this policy first and use 'commit confirmed'; narrowing it blocks unlisted traffic.")),
    Rule("JUNOS-018", "Permitted traffic not logged", "Low", "Firewall Policy", "JUNOS-POL-002",
         "{n} permit polic(ies) do not log sessions.", "Allowed connections cannot be investigated afterwards.",
         "Add 'then log session-close' (or session-init) to permit policies.", c_policy_log, applies=r"\bsecurity\b.*\bpolicies\b|^\s*policies\s*\{",
         fix=("Log permitted sessions.", ["set security policies from-zone <FROM> to-zone <TO> policy <POLICY> then log session-close"], False, None)),
    Rule("JUNOS-019", "BGP without authentication", "Medium", "Routing", "JUNOS-RT-001", "{n} BGP group(s) have no authentication key.",
         "Sessions can be reset or routes injected by spoofed peers.", "Configure 'authentication-key' or a key chain for every BGP group or neighbor.",
         c_bgp, applies=r"\bbgp\b", fix=("Authenticate BGP.", ["set protocols bgp group <GROUP> authentication-key <BGP-KEY>"], True,
                                         "The peer must use the same key; sessions reset.")),
    Rule("JUNOS-020", "OSPF interfaces without authentication", "Medium", "Routing", "JUNOS-RT-002",
         "{n} OSPF interface(s) have no authentication.", "Spoofed OSPF packets can inject or withdraw routes.",
         "Configure MD5 or SHA authentication on OSPF interfaces.", c_ospf, applies=r"\bospf3?\b", implementation="partial",
         fix=("Authenticate OSPF.", ["set protocols ospf area <AREA> interface <IF> authentication md5 1 key <OSPF-KEY>"], True, "Configure neighbors at the same time.")),
    Rule("JUNOS-021", "ICMP redirects not disabled", "Low", "Data Plane", "JUNOS-DP-001", "ICMP redirects are not disabled globally.",
         "Redirects can be used to steer traffic and reveal topology.", "Configure 'set system no-redirects'.", c_redirects,
         fix=("Disable ICMP redirects.", ["set system no-redirects"], False, None)),
    Rule("JUNOS-022", "Console and auxiliary ports not hardened", "Low", "Administration", "JUNOS-ADM-003",
         "{n} console/auxiliary port setting(s) are missing.", "An unused auxiliary port or a console session left logged in gives physical attackers access.",
         "Disable the auxiliary port and log out console sessions on disconnect.", c_ports,
         fix=("Harden console ports.", ["set system ports auxiliary disable", "set system ports console log-out-on-disconnect"], False, None)),
]

PACK = Pack(vendor=JUNOS, family="juniper-junos", prefix="JUNOS", os_name="Junos OS", rules=RULES,
            context=lambda raw: Ctx(raw, junos_statements(raw)), facts=_facts, document=_doc, comment="#",
            script_open=["configure private"], script_close=["commit check", "commit confirmed 10", "# then 'commit' to keep the change"],
            collection="show configuration | display set  (or 'show configuration'), plus 'show version' for the exact release")
