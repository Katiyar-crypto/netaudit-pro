"""Cisco NX-OS (Nexus) checks, from 'show running-config'.

Requirements follow the Cisco NX-OS hardening guide and the DISA Cisco NX-OS switch NDM STIG (NetAudit's wording).
"""
from __future__ import annotations

import re

from ..parser import CISCO_NXOS
from .base import Ctx, Pack, Rule, child


def _missing(text):
    return [(text, None)]


def _applied_acls(ctx: Ctx) -> set[str]:
    return set(ctx.values(r"^\s*ip access-group\s+(\S+)\s+(?:in|out)\b")) | set(ctx.values(r"^\s*(?:ip\s+)?access-class\s+(\S+)\s+in\b"))


def c_telnet(ctx):
    return ctx.find(r"^feature telnet\s*$")


def c_community(ctx):
    return ctx.find(r"^snmp-server community\s+")


def c_snmp_user(ctx):
    return [(t, n) for t, n in ctx.find(r"^snmp-server user\s+\S+\s+\S+\s+auth\s+") if not re.search(r"\bpriv\b", t) or re.search(r"\bauth\s+md5\b", t)]


def c_logging(ctx):
    return [] if ctx.has(r"^logging server\s+") else _missing("No 'logging server' is configured")


def c_ntp(ctx):
    return [] if ctx.has(r"^ntp server\s+") else _missing("No 'ntp server' is configured")


def c_ntp_auth(ctx):
    servers = ctx.find(r"^ntp server\s+")
    out = [] if ctx.has(r"^ntp authenticate\s*$") else [("ntp authenticate is not configured", None)]
    if not ctx.has(r"^ntp trusted-key\s+\d+"):
        out.append(("No 'ntp trusted-key' is configured", None))
    return out + [(t, n) for t, n in servers if not re.search(r"\bkey\s+\d+", t)]


def c_banner(ctx):
    return [] if ctx.has(r"^banner (motd|exec)\s+") else _missing("No 'banner motd' is configured")


def c_timeout(ctx):
    out = []
    for label in ("line vty", "line console"):
        blocks = ctx.blocks(rf"^{label}\s*$")
        if not blocks:
            out.append((f"{label}: no exec-timeout (default never)", None))
            continue
        for (h, n), kids in blocks:
            t = child(kids, r"^exec-timeout\s+(\d+)")
            if not t:
                out.append((f"{h}: no exec-timeout (default never)", n))
            elif int(t[0].split()[1]) == 0 or int(t[0].split()[1]) > 10:
                out.append((f"{h}: {t[0]}", t[1]))
    return out


def c_vty_acl(ctx):
    vty = ctx.blocks(r"^line vty\s*$")
    if any(child(kids, r"^(?:ip\s+)?access-class\s+\S+\s+in\b") for _, kids in vty):
        return []
    mgmt = [kids for (h, _), kids in ctx.blocks(r"^interface mgmt0\s*$")]
    if any(child(k, r"^ip access-group\s+\S+\s+in\b") for k in mgmt):
        return []
    return [(vty[0][0][0], vty[0][0][1])] if vty else _missing("line vty has no access-class and mgmt0 has no inbound ACL")


def c_aaa(ctx):
    return [] if ctx.has(r"^aaa authentication login default group\s+\S+") else \
        _missing("No 'aaa authentication login default group <TACACS+/RADIUS group>' is configured")


def c_strength(ctx):
    return ctx.find(r"^no password strength-check\s*$")


def c_cleartext_user(ctx):
    return ctx.find(r"^username\s+\S+\s+password\s+0\s+")


def c_nxapi(ctx):
    if not ctx.has(r"^feature nxapi\s*$"):
        return []
    return ctx.find(r"^nxapi http port\s+\d+")


def c_ssh_key(ctx):
    return [(t, n) for t, n in ctx.find(r"^ssh key rsa\s+(\d+)") if int(t.split()[3]) < 2048]


def c_acl_any(ctx):
    applied = _applied_acls(ctx)
    out = []
    for (h, n), kids in ctx.blocks(r"^ip access-list\s+\S+"):
        name = h.split()[2]
        if name in applied and not name.lower().startswith("copp"):
            out += [(f"{h}: {t}", ln) for t, ln in kids if re.match(r"^(\d+\s+)?permit\s+ip\s+any\s+any\s*(log)?$", t, re.I)]
    return out


def _bgp_neighbors(ctx: Ctx):
    """(neighbor line hit, has password) using indentation inside 'router bgp'."""
    out, in_bgp, cur, cur_indent = [], False, None, 0
    for t, n in ctx.stmts:
        if t and not t[0].isspace():
            in_bgp = t.startswith("router bgp")
            if cur:
                out.append(cur)
            cur = None
            continue
        if not in_bgp or not t.strip():
            continue
        indent = len(t) - len(t.lstrip())
        s = t.strip()
        if s.startswith("neighbor ") and (cur is None or indent <= cur_indent):
            if cur:
                out.append(cur)
            cur, cur_indent = [(s, n), False, False], indent
        elif cur and indent > cur_indent:
            if s.startswith("password "):
                cur[1] = True
            if s.startswith("inherit peer"):
                cur[2] = True
        elif cur and indent <= cur_indent:
            out.append(cur)
            cur = None
    if cur:
        out.append(cur)
    return out


def c_bgp(ctx):
    return [hit for hit, has_pw, inherits in _bgp_neighbors(ctx) if not has_pw and not inherits]


def c_ospf(ctx):
    if ctx.has(r"^\s*area\s+\S+\s+authentication\b") or ctx.has(r"^\s*ip ospf authentication\b"):
        return []
    return ctx.find(r"^router ospf\s+\S+")


def c_bash(ctx):
    return ctx.find(r"^feature bash-shell\s*$")


def c_directed(ctx):
    return ctx.find(r"^\s+ip directed-broadcast\b")


def c_no_password(ctx):
    """Local accounts with no usable password and no SSH key. 'password 5 !' means no password is set."""
    users: dict[str, dict] = {}
    for t, n in ctx.find(r"^username\s+\S+"):
        name = t.split()[1]
        u = users.setdefault(name, {"line": n, "pw": False, "key": False})
        m = re.search(r"\bpassword\s+(?:\d\s+)?(\S+)", t)
        if m and m.group(1) != "!":
            u["pw"] = True
        if re.search(r"\bsshkey\b", t):
            u["key"] = True
    return [(f"username {name}: no SSH key and no password", u["line"]) for name, u in users.items() if not u["pw"] and not u["key"]]


def c_md5_hash(ctx):
    return [(f"username {t.split()[1]}: hash type MD5-crypt ($1$)", n) for t, n in ctx.find(r"^username\s+\S+\s+password\s+5\s+\$1\$")]


def c_cdp(ctx):
    return [] if ctx.has(r"^no\s+cdp\s+enable\s*$") else [("cdp enable (default): CDP not disabled globally", None)]


def _l2(ctx):
    """Interface blocks with their children, as (name, line, children-text)."""
    return [(h.split(None, 1)[1], n, "\n".join(k for k, _ in kids)) for (h, n), kids in ctx.blocks(r"^interface\s+\S+")]


def c_trunk_all(ctx):
    out = []
    for name, n, body in _l2(ctx):
        if not re.search(r"(?m)^switchport mode trunk\s*$", body) or re.search(r"(?m)^switchport trunk allowed vlan\s", body):
            continue
        if re.search(r"(?m)^(vpc peer-link|channel-group\s)", body):      # vPC peer-links must carry every vPC VLAN
            continue
        out.append((f"interface {name}: trunk with no allowed-VLAN list", n))
    return out


def c_bpduguard(ctx):
    if ctx.has(r"^spanning-tree port type edge bpduguard default\s*$"):
        return []
    out = []
    for name, n, body in _l2(ctx):
        edge = re.search(r"(?m)^spanning-tree port type edge(\s+trunk)?\s*$", body)
        access = re.search(r"(?m)^switchport mode access\s*$", body) or (re.search(r"(?m)^switchport access vlan\s", body) and not re.search(r"(?m)^switchport mode trunk", body))
        if (edge or access) and not re.search(r"(?m)^spanning-tree bpduguard enable\s*$", body) and not re.search(r"(?m)^shutdown\s*$", body):
            out.append((f"interface {name}: {'edge' if edge else 'access'} port without BPDU guard", n))
    return out


def _doc(ctx: Ctx) -> dict:
    interfaces = []
    for (h, n), kids in ctx.blocks(r"^interface\s+\S+"):
        get = lambda p: (child(kids, p) or ("", None))[0]
        interfaces.append({"name": h.split(None, 1)[1], "description": get(r"^description\s").partition(" ")[2],
                           "address": get(r"^ip address\s").partition(" ")[2].partition(" ")[2], "vrf": get(r"^vrf member\s").split()[-1] if get(r"^vrf member\s") else "",
                           "status": "shutdown" if child(kids, r"^shutdown\s*$") else ("no shutdown" if child(kids, r"^no shutdown\s*$") else ""),
                           "switchport": get(r"^switchport mode\s").partition("mode ")[2], "acl_in": " ".join(re.findall(r"ip access-group (\S+) in", " ".join(k for k, _ in kids))),
                           "acl_out": " ".join(re.findall(r"ip access-group (\S+) out", " ".join(k for k, _ in kids)))})
    users = [{"name": t.split()[1], "privilege": (re.search(r"\brole\s+(\S+)", t) or [None, ""])[1],
              "credential": "cleartext" if re.search(r"password 0\b", t) else "hashed" if "password" in t else "none"} for t, _ in ctx.find(r"^username\s+\S+")]
    services = [{"service": t.split(None, 1)[1], "setting": t} for t, _ in ctx.find(r"^feature\s+\S+")]
    return {"interfaces": interfaces, "users": users, "services": services,
            "routing": [{"process": t, "networks": "", "neighbors": "", "authentication": "", "passive": ""} for t, _ in ctx.find(r"^router\s+\S+")]}


def _facts(text: str) -> dict:
    out = {}
    m = re.search(r"(?im)^\s*NXOS: version\s+(\S+)", text) or re.search(r"(?im)^\s*version\s+(\S+)", text)
    if m:
        out["os_version"] = m.group(1)
    m = re.search(r"(?im)^\s*cisco\s+(Nexus\S*|N\dK\S*)\s", text) or re.search(r"(?im)^\s*cisco\s+(Nexus\s?\d+\S*)", text)
    if m:
        out["model"] = m.group(1)
    m = re.search(r"(?im)^\s*Processor Board ID\s+(\S+)", text)
    if m:
        out["serial_number"] = m.group(1)
    return out


RULES = [
    Rule("NXOS-001", "Telnet server enabled", "High", "Management Access", "NXOS-MGMT-001",
         "The Telnet feature is enabled.", "Telnet sends administrator credentials and sessions in clear text.",
         "Disable Telnet and use SSH.", c_telnet, fix=("Disable Telnet.", ["no feature telnet"], True, "Confirm SSH access first.")),
    Rule("NXOS-002", "Management lines not restricted by an ACL", "High", "Management Access", "NXOS-MGMT-002",
         "Neither 'line vty' nor mgmt0 restricts which hosts can open management sessions.",
         "Anyone who can reach the switch can attempt to log in.", "Apply an inbound access-class to line vty that permits only the management network.",
         c_vty_acl, fix=("Restrict VTY access.", ["ip access-list MGMT-ONLY", " 10 permit tcp <MGMT-SUBNET>/<LEN> any eq 22", " 20 deny ip any any log",
                                                 "line vty", " access-class MGMT-ONLY in"], True, "Make sure your own address is in MGMT-ONLY.")),
    Rule("NXOS-003", "SNMP community strings configured", "Medium", "SNMP", "NXOS-SNMP-001",
         "{n} SNMPv1/v2c community string(s) are configured.", "Community strings travel in clear text and give access to device information.",
         "Use SNMPv3 users with SHA authentication and AES privacy; remove communities.", c_community,
         fix=("Remove SNMP communities.", ["no snmp-server community <COMMUNITY>",
                                           "snmp-server user <USER> network-operator auth sha <AUTH-PASS> priv aes-128 <PRIV-PASS>"], False, None)),
    Rule("NXOS-004", "SNMPv3 user without privacy or with MD5", "Medium", "SNMP", "NXOS-SNMP-002",
         "{n} SNMPv3 user(s) have no privacy (encryption) or authenticate with MD5.", "SNMP traffic can be read or forged.",
         "Use 'auth sha' (or sha-256) with 'priv aes-128' for every SNMPv3 user.", c_snmp_user, applies=r"^\s*snmp-server\s+user\b",
         fix=("Re-create SNMPv3 users with SHA and AES.", lambda f: [f"snmp-server user {e.split()[2]} {e.split()[3]} auth sha <AUTH-PASS> priv aes-128 <PRIV-PASS>"
              for e in f.evidence if e.startswith("snmp-server user")], False, "Update the monitoring system with the new credentials.")),
    Rule("NXOS-005", "No remote syslog server", "Medium", "Logging", "NXOS-LOG-001",
         "No syslog server is configured.", "Logs stay on the switch and are lost on reboot or tampering.",
         "Send logs to at least one central syslog server.", c_logging,
         fix=("Send logs to a syslog server.", ["logging server <SYSLOG-IP> 6 use-vrf management", "logging timestamp milliseconds"], False, None)),
    Rule("NXOS-006", "No NTP server configured", "Low", "Time", "NXOS-TIME-001", "No NTP server is configured.",
         "Inaccurate clocks make log correlation unreliable.", "Configure at least two NTP servers.", c_ntp,
         fix=("Configure NTP.", ["ntp server <NTP-IP-1> use-vrf management", "ntp server <NTP-IP-2> use-vrf management"], False, None)),
    Rule("NXOS-007", "NTP sources not authenticated", "Low", "Time", "NXOS-TIME-002", "NTP authentication is incomplete ({n} item(s)).",
         "A spoofed time source can shift the clock.", "Enable NTP authentication with a trusted key used by every server.", c_ntp_auth,
         applies=r"^\s*ntp\s+server\b", fix=("Authenticate NTP.", ["ntp authentication-key 1 md5 <NTP-KEY> 7", "ntp trusted-key 1",
                                                                     "ntp authenticate", "ntp server <NTP-IP> key 1"], False, None)),
    Rule("NXOS-008", "No login banner", "Low", "Administration", "NXOS-ADM-001", "No MOTD banner is configured.",
         "Users are not warned that access is restricted and monitored.", "Configure a banner with the approved notice.", c_banner,
         fix=("Add a banner.", ["banner motd #<APPROVED-NOTICE-TEXT>#"], False, None)),
    Rule("NXOS-009", "Management session idle timeout missing or too long", "Medium", "Administration", "NXOS-ADM-002",
         "{n} management line(s) have no idle timeout or one above 10 minutes.", "Unattended sessions can be used by someone else.",
         "Set 'exec-timeout 10' or less on line vty and line console.", c_timeout,
         fix=("Set idle timeouts.", ["line vty", " exec-timeout 10", "line console", " exec-timeout 10"], False, None)),
    Rule("NXOS-010", "Administrator logins not using a central AAA server", "Medium", "Authentication", "NXOS-AUTH-001",
         "Logins are not authenticated against a TACACS+ or RADIUS group.", "Accounts are managed per device, without central control or accounting.",
         "Configure 'aaa authentication login default group <group>' with local fallback.", c_aaa,
         fix=("Use central AAA.", ["feature tacacs+", "tacacs-server host <SERVER-IP> key 7 <KEY>", "aaa group server tacacs+ <GROUP>",
                                   " server <SERVER-IP>", " use-vrf management", "aaa authentication login default group <GROUP>"], True, "Test in a second session first.")),
    Rule("NXOS-011", "Password strength checking disabled", "Medium", "Authentication", "NXOS-AUTH-002",
         "'no password strength-check' is configured.", "Weak local passwords are accepted.", "Re-enable password strength checking.",
         c_strength, fix=("Enable password strength checking.", ["password strength-check"], False, None)),
    Rule("NXOS-012", "Local account with a clear-text password", "High", "Authentication", "NXOS-AUTH-003",
         "{n} local account(s) are configured with a type 0 (clear-text) password.", "Anyone with the configuration can read the password.",
         "Set the password again so it is stored hashed.", c_cleartext_user,
         fix=("Re-set passwords so they are hashed.", lambda f: [f"username {e.split()[1]} password <NEW-STRONG-SECRET>" for e in f.evidence if e.startswith("username")], False, None)),
    Rule("NXOS-013", "NX-API reachable over HTTP", "Medium", "Management Access", "NXOS-MGMT-003",
         "NX-API listens on clear-text HTTP.", "API credentials and commands can be intercepted.", "Disable HTTP and use NX-API over HTTPS only.",
         c_nxapi, applies=r"^\s*feature\s+nxapi\b", fix=("Disable NX-API HTTP.", ["no nxapi http"], False, None)),
    Rule("NXOS-014", "SSH host key shorter than 2048 bits", "Medium", "Cryptography", "NXOS-CRYPTO-001",
         "The SSH RSA host key is shorter than 2048 bits.", "Short keys can be broken, exposing management sessions.",
         "Generate an RSA key of 2048 bits or more.", c_ssh_key, applies=r"^\s*ssh\s+key\b",
         fix=("Regenerate the SSH key.", ["no feature ssh", "ssh key rsa 3072 force", "feature ssh"], True, "SSH is briefly unavailable; use the console.")),
    Rule("NXOS-015", "Applied ACL permits any IP traffic", "High", "Access Control", "NXOS-ACL-001",
         "{n} entr(ies) in applied ACLs permit ip any any.", "The ACL does not restrict traffic where it is applied.",
         "Replace permit ip any any with the required sources, destinations and services.", c_acl_any, applies=r"^\s*ip\s+access-list\b",
         fix=("Replace the permit-any entry.", lambda f: [x for e in f.evidence for name, entry in [e.split(": ", 1)] for x in
              (name, f"  5 permit tcp <SOURCE>/<LEN> <DESTINATION>/<LEN> eq <PORT>", f"  no {entry}")], True,
              "Agree the required flows first ('show ip access-lists' hit counts); removing the entry stops all other traffic.")),
    Rule("NXOS-016", "BGP neighbor without authentication", "Medium", "Routing", "NXOS-RT-001",
         "{n} BGP neighbor(s) have no password and inherit no peer template.", "Sessions can be reset or routes injected by spoofed peers.",
         "Configure a password (TCP MD5 or TCP-AO) for every BGP neighbor.", c_bgp, applies=r"^\s*router\s+bgp\b",
         fix=("Authenticate BGP neighbors.", lambda f: ["router bgp <ASN>"] + [x for e in f.evidence for x in (f" {e}", "  password <BGP-KEY>")], True,
              "Configure the same key on the peer; the session resets.")),
    Rule("NXOS-017", "OSPF without authentication", "Medium", "Routing", "NXOS-RT-002",
         "OSPF runs without area or interface authentication.", "Spoofed OSPF packets can inject or withdraw routes.",
         "Enable OSPF message-digest (or SHA) authentication on areas or interfaces.", c_ospf, applies=r"^\s*router\s+ospf\b", implementation="partial",
         fix=("Authenticate OSPF.", ["interface <INTERFACE>", "  ip ospf authentication message-digest", "  ip ospf message-digest-key 1 md5 <OSPF-KEY>"], True,
              "Configure all neighbors on the segment at the same time; adjacencies drop until keys match.")),
    Rule("NXOS-018", "Bash shell feature enabled", "Medium", "Management Access", "NXOS-MGMT-004",
         "The bash-shell feature is enabled.", "Administrators can run unrestricted Linux commands, bypassing command authorization and accounting.",
         "Disable bash-shell unless operationally required and approved.", c_bash, fix=("Disable bash-shell.", ["no feature bash-shell"], False, None)),
    Rule("NXOS-019", "IP directed broadcast enabled", "Medium", "Data Plane", "NXOS-DP-001",
         "{n} interface(s) forward directed broadcasts.", "Enables smurf-style amplification attacks.", "Remove 'ip directed-broadcast'.",
         c_directed, fix=("Disable directed broadcast.", ["interface <INTERFACE>", " no ip directed-broadcast"], False, None)),
    # ---- added in v2.4 after the Nipper comparison (docs/NIPPER-COMPARISON.md)
    Rule("NXOS-020", "Local account with no password and no SSH key", "Low", "Authentication", "NXOS-AUTH-003",
         "{n} local account(s) have neither a password ('password 5 !' or none) nor an SSH key.",
         "The account cannot log in with a password today, but it is easy to enable by mistake and hides in reviews.",
         "Remove unused accounts, or give them a strong password or SSH key.", c_no_password,
         fix=("Remove or secure the account.", ["no username <USER>"], False, "Check the account is not used by automation first.")),
    Rule("NXOS-021", "Local password stored as MD5-crypt", "Medium", "Authentication", "NXOS-AUTH-004",
         "{n} local account(s) store their password as MD5-crypt ('$1$'), a fast hash that is practical to crack offline.",
         "Anyone who obtains the configuration can recover weak and medium-strength passwords.",
         "Set the passwords again so NX-OS stores them with SHA-256 crypt ('$5$').", c_md5_hash,
         fix=("Re-enter the password.", ["username <USER> password <NEW-PASSWORD> role <ROLE>"], False, None)),
    Rule("NXOS-022", "CDP enabled", "Low", "Network Services", "NXOS-SVC-001",
         "CDP is enabled globally (the default).", "Neighbors on every port learn the switch model, software version and addresses.",
         "Disable CDP globally, or on all ports that face untrusted networks.", c_cdp,
         fix=("Disable CDP.", ["no cdp enable"], False, "Some phones and management tools rely on CDP; use LLDP or disable it per interface instead.")),
    Rule("NXOS-023", "Trunk carries all VLANs", "Low", "Layer 2 Security", "NXOS-L2-001",
         "{n} trunk(s) have no 'switchport trunk allowed vlan' list (vPC peer-links and port-channel members excluded).",
         "Every VLAN reaches the far end, widening the reach of a compromised or misconfigured device.",
         "Allow only the VLANs each trunk needs.", c_trunk_all, applies=r"switchport mode trunk",
         fix=("Restrict the VLAN list.", ["interface <INTERFACE>", " switchport trunk allowed vlan <LIST>"], True,
              "Leaving out a VLAN the far end needs breaks it; compare with 'show interface trunk' first.")),
    Rule("NXOS-024", "Access or edge port without BPDU guard", "Low", "Layer 2 Security", "NXOS-L2-002",
         "{n} access or edge port(s) have no BPDU guard, and it is not enabled by default for edge ports.",
         "A switch plugged into a user port can join the spanning tree, cause loops or attempt to become root.",
         "Enable BPDU guard for all edge ports by default.", c_bpduguard, applies=r"switchport|spanning-tree",
         fix=("Enable BPDU guard by default.", ["spanning-tree port type edge bpduguard default"], False, None)),
    Rule("NXOS-025", "IP source routing not disabled", "Low", "Network Services", "NXOS-NET-003",
         "'no ip source-route' is not configured, and NX-OS forwards source-routed IPv4 packets by default.",
         "A sender can choose the path its packets take, which helps bypass filtering and spoof trusted paths.",
         "Disable IP source routing.", lambda ctx: [] if ctx.has(r"^no ip source-route\s*$") else [("no 'no ip source-route' line", None)],
         fix=("Disable source routing.", ["no ip source-route"], False, None)),
]

PACK = Pack(vendor=CISCO_NXOS, family="cisco-nxos", prefix="NXOS", os_name="Cisco NX-OS", rules=RULES,
            context=lambda raw: Ctx(raw), facts=_facts, document=_doc,
            collection="show running-config (and 'show version' for the exact release, model and serial)")
