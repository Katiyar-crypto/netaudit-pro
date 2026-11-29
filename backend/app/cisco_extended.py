"""Cisco IOS/IOS XE hardening checks (CISCO-022 … CISCO-057).

v1.6.0 accuracy rules
---------------------
``show running-config`` omits most defaults. A check therefore has to know
whether the secure state is the default (then only an explicit insecure line
is a finding) or the insecure state is the default (then the *absence* of the
hardening command is the finding). Each check below documents which case it
implements. Checks operate on the indentation-aware block model built by the
parser (``ios_blocks``), so one VTY range, interface or process can never be
satisfied by a command that belongs to another.
"""
from __future__ import annotations

import re

from .models import Finding
from .parser import ParsedConfig

MAX_LISTED = 25


def _f(rule_id, title, severity, category, description, impact, recommendation, evidence, section=""):
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category,
                   description=description, impact=impact, recommendation=recommendation,
                   evidence=[str(x) for x in evidence[: MAX_LISTED + 2]], section=section)


def _has(pattern: str, text: str) -> bool:
    return re.search(pattern, text, re.I | re.M) is not None


def _lines_matching(lines, pattern):
    rx = re.compile(pattern, re.I)
    return [x.strip() for x in lines if rx.search(x)]


def _listing(items: list[str], noun: str) -> list[str]:
    shown = items[:MAX_LISTED]
    extra = len(items) - len(shown)
    return shown + ([f"… and {extra} more {noun}"] if extra > 0 else [])


def blocks(cfg: ParsedConfig, header_pattern: str) -> list[dict]:
    rx = re.compile(header_pattern, re.I)
    return [b for b in cfg.metadata.get("ios_blocks", []) if rx.match(b["header"])]


def aaa_state(raw: str) -> dict:
    lists = set(re.findall(r"(?im)^\s*aaa\s+authentication\s+login\s+(\S+)\s+\S+", raw))
    return {"new_model": _has(r"^\s*aaa\s+new-model\b", raw), "login_lists": {x.lower() for x in lists}}


def ssh_in_use(cfg: ParsedConfig) -> bool:
    raw = cfg.raw
    if _has(r"^\s*ip\s+ssh\b", raw) or _has(r"^\s*crypto\s+key\s+generate\s+rsa\b", raw):
        return True
    return any(_has(r"^\s*transport\s+input\s+.*\bssh\b", "\n".join(b["lines"])) for b in blocks(cfg, r"^line\s+vty\b"))


def _routed_interfaces(cfg: ParsedConfig) -> list[dict]:
    out = []
    shut = {b["header"]: any(l.strip().lower() == "shutdown" for l in b["lines"]) for b in blocks(cfg, r"^interface\s+")}
    for block in blocks(cfg, r"^interface\s+"):
        name = block["header"].split(None, 1)[1] if " " in block["header"] else block["header"]
        if "." in name and shut.get("interface " + name.split(".")[0], False):
            continue  # subinterface under a shut-down parent is down
        if re.match(r"(?i)^(loopback|null|nve|virtual-template|virtual-access)", name):
            continue
        body = "\n".join(block["lines"])
        if _has(r"^\s*shutdown\s*$", body):
            continue
        if _has(r"^\s*ip\s+address\s+(?:\d|dhcp|negotiated|unnumbered)", body) or _has(r"^\s*ip\s+unnumbered\b", body):
            out.append(block)
    return out


def audit_cisco_extended(cfg: ParsedConfig) -> list[Finding]:
    raw = cfg.raw
    lines = cfg.lines
    out: list[Finding] = []
    aaa = aaa_state(raw)
    vty_blocks = blocks(cfg, r"^line\s+vty\b")

    # ---------------------------------------------------------------- global services
    # IP source routing is ENABLED by default on IOS/IOS XE: absence of "no ip source-route" is a finding.
    explicit_sr = _lines_matching(lines, r"^\s*ip\s+source-route\s*$")
    if explicit_sr or not _has(r"^\s*no\s+ip\s+source-route\b", raw):
        out.append(_f("CISCO-022", "IP source routing not disabled", "High" if explicit_sr else "Medium", "IPv4 Hardening",
            "IP source routing is explicitly enabled." if explicit_sr else
            "The configuration does not contain 'no ip source-route'. IP source routing is enabled by default on IOS and IOS XE, and defaults are not shown in the running configuration.",
            "Packets may specify their own route through the network, potentially bypassing intended path controls and filtering.",
            "Configure 'no ip source-route' in global configuration unless a documented requirement exists.",
            explicit_sr or ["'no ip source-route' not present (platform default: enabled)"], "global"))

    small_services = _lines_matching(lines, r"^\s*service\s+(?:tcp|udp)-small-servers\b") + _lines_matching(lines, r"^\s*(?:ip\s+)?finger\b")
    if small_services:
        out.append(_f("CISCO-023", "Legacy small-server or Finger service enabled", "Medium", "System Services",
            "A legacy TCP/UDP small-server or Finger service directive is enabled.",
            "Unnecessary legacy services increase the device's exposed attack surface.",
            "Disable legacy services ('no service tcp-small-servers', 'no service udp-small-servers', 'no ip finger').",
            small_services, "global"))

    # BOOTP server is ENABLED by default on IOS/IOS XE.
    explicit_bootp = _lines_matching(lines, r"^\s*ip\s+bootp\s+server\b")
    if explicit_bootp or not _has(r"^\s*no\s+ip\s+bootp\s+server\b", raw):
        out.append(_f("CISCO-024", "BOOTP server not disabled", "Medium" if explicit_bootp else "Low", "System Services",
            "The IP BOOTP server is explicitly enabled." if explicit_bootp else
            "The configuration does not contain 'no ip bootp server'. The BOOTP server is enabled by default and the default is not shown in the running configuration.",
            "An unnecessary legacy address-assignment service expands the control-plane attack surface.",
            "Configure 'no ip bootp server' unless the device is an approved BOOTP server.",
            explicit_bootp or ["'no ip bootp server' not present (platform default: enabled)"], "global"))

    # ---------------------------------------------------------------- SSH and web management
    ssh_v1 = _lines_matching(lines, r"^\s*ip\s+ssh\s+version\s+1\b")
    if ssh_v1:
        out.append(_f("CISCO-025", "SSH protocol version 1 enabled", "High", "Management Access",
            "The device explicitly selects SSH protocol version 1.",
            "SSH version 1 has known design and cryptographic weaknesses compared with SSHv2.",
            "Configure 'ip ssh version 2' and validate client compatibility.", ssh_v1, "global"))
    elif ssh_in_use(cfg) and not _has(r"^\s*ip\s+ssh\s+version\s+2\b", raw):
        out.append(_f("CISCO-025", "SSH version 2 not explicitly enforced", "Medium", "Management Access",
            "SSH is in use but 'ip ssh version 2' is not configured. Without it many IOS/IOS XE releases run in compatibility mode (1.99) and accept SSHv1 clients.",
            "Clients may negotiate the weaker SSHv1 protocol.",
            "Configure 'ip ssh version 2' and confirm with 'show ip ssh' on the target release.",
            ["SSH configured; 'ip ssh version 2' not present"], "global"))

    if ssh_in_use(cfg):
        ssh_weak = [x for x in _lines_matching(lines, r"^\s*ip\s+ssh\s+(?:time-out|authentication-retries)\b")
                    if _has(r"time-out\s+(?:6[1-9]|[7-9]\d|[1-9]\d{2,})\b", x) or _has(r"authentication-retries\s+(?:[4-9]|\d{2,})\b", x)]
        if ssh_weak:
            out.append(_f("CISCO-026", "SSH timeout or authentication retry limit is permissive", "Low", "Management Access",
                "SSH negotiation timeout exceeds 60 seconds or authentication retries exceed three.",
                "Long negotiation windows and repeated authentication attempts increase the opportunity for guessing.",
                "Set 'ip ssh time-out 60' (or lower) and 'ip ssh authentication-retries 3' (or lower).",
                ssh_weak, "global"))

    if _has(r"^\s*ip\s+http\s+secure-server\b", raw) and not _has(r"^\s*ip\s+http\s+access-class\s+", raw):
        out.append(_f("CISCO-027", "HTTPS management service has no HTTP access-class restriction", "Medium", "Management Access",
            "The HTTPS management server is enabled, but no 'ip http access-class' restriction was identified.",
            "The web management plane may be reachable from broader source networks than intended.",
            "Restrict HTTPS management with 'ip http access-class <ACL>' or disable it with 'no ip http secure-server' if unused.",
            _lines_matching(lines, r"^\s*ip\s+http\s+secure-server\b"), "global"))

    # ---------------------------------------------------------------- administrative lines
    # exec-timeout default is 10 minutes and is NOT shown; only 0 0 / "no exec-timeout" / > 10 min are findings.
    for block in blocks(cfg, r"^line\s+(?:vty|con(?:sole)?|aux)\b"):
        body = "\n".join(block["lines"])
        kind = block["header"].split()[1].lower()
        kind = "vty" if kind == "vty" else "console" if kind.startswith("con") else "aux"
        rid = "CISCO-028" if kind == "vty" else "CISCO-029"
        m = re.search(r"(?im)^\s*exec-timeout\s+(\d+)(?:\s+(\d+))?", body)
        if _has(r"^\s*no\s+exec-timeout\b", body):
            seconds, ev = 0, "no exec-timeout"
        elif m:
            seconds, ev = int(m.group(1)) * 60 + int(m.group(2) or 0), m.group(0).strip()
        else:
            continue  # default 10 minutes
        if seconds == 0 or seconds > 600:
            out.append(_f(rid, f"{kind.upper()} line idle timeout disabled or longer than 10 minutes", "Medium", "Authentication",
                f"Line '{block['header']}' sets {'no idle timeout' if seconds == 0 else f'an idle timeout of {seconds // 60} minutes'}.",
                "An unattended administrative session may remain usable for an extended period or indefinitely.",
                "Set 'exec-timeout 10 0' or lower on administrative lines, consistent with console recovery requirements.",
                [block["header"], ev], block["header"]))

    for block in vty_blocks:
        body = "\n".join(block["lines"])
        if not aaa["new_model"] and _has(r"^\s*password\s+\S+", body) and not _has(r"^\s*login\s+local\b", body):
            out.append(_f("CISCO-030", "VTY line relies on a shared line password", "Medium", "Authentication",
                "The VTY range authenticates with a line password instead of individual local or AAA accounts.",
                "Shared line passwords provide no individual accountability and tend to be reused.",
                "Use 'login local' with individual accounts or AAA login authentication, and remove the line password.",
                [block["header"], "line password present (value withheld)"], block["header"]))

    local_passwords = [x for x in _lines_matching(lines, r"^\s*username\s+\S+.*\bpassword\s+") if not _has(r"\bsecret\s+", x)]
    if local_passwords:
        out.append(_f("CISCO-031", "Local user configured with password instead of secret", "High", "Authentication",
            "One or more local username statements use the 'password' keyword rather than 'secret'.",
            "The credential is stored in clear text or reversible type 7 obfuscation in the configuration.",
            "Replace with 'username <name> secret <value>' (type 8/9 where supported) or centralized AAA; rotate affected credentials.",
            [re.sub(r"(?i)(password\s+(?:\d\s+)?)\S+", r"\1<REDACTED>", x) for x in local_passwords], "global"))

    weak_secrets = _lines_matching(lines, r"^\s*(?:enable\s+secret|username\s+\S+.*\bsecret)\s+(?:5|7)\s+")
    if weak_secrets:
        out.append(_f("CISCO-032", "Legacy or weak secret hash type configured", "Medium", "Authentication",
            "A type 5 (MD5) or type 7 secret declaration was identified.",
            "Legacy hash or reversible formats offer weak protection if configuration backups are exposed.",
            "Migrate to type 8 (PBKDF2) or type 9 (scrypt) secrets where supported and rotate affected credentials.",
            ["Legacy secret type 5/7 detected; credential values withheld"], "global"))

    for block in vty_blocks:
        transport = next((x for x in block["lines"] if _has(r"^\s*transport\s+input\b", x)), None)
        if transport is None or _has(r"^\s*transport\s+input\s+.*\b(?:all|telnet|rlogin)\b", transport):
            out.append(_f("CISCO-055", "VTY transport input is not explicitly restricted to SSH", "High", "Management Access",
                "The VTY range does not explicitly restrict inbound transports to SSH, or it allows all/Telnet/R-services.",
                "Clear-text or unnecessary remote management protocols may be accepted.",
                "Set 'transport input ssh' on every VTY range and validate management access before saving.",
                [block["header"], transport or "No transport input directive identified"], block["header"]))

        # Login evaluation is AAA-aware: with aaa new-model, a VTY range without "login authentication"
        # uses the "default" method list, which IOS does not display under the line.
        body = "\n".join(block["lines"])
        problem = None
        if _has(r"^\s*no\s+login\s*$", body):
            problem = ("VTY authentication explicitly disabled", "The VTY range contains 'no login', permitting access without authentication.", "no login")
        elif aaa["new_model"]:
            m = re.search(r"(?im)^\s*login\s+authentication\s+(\S+)", body)
            list_name = (m.group(1) if m else "default").lower()
            if list_name not in aaa["login_lists"]:
                problem = ("VTY login method list not defined",
                           f"The VTY range uses AAA login method list '{list_name}', but no matching 'aaa authentication login {list_name}' statement exists.",
                           m.group(0).strip() if m else "No login authentication directive; implicit 'default' list is not defined")
        elif not _has(r"^\s*login(?:\s+local)?\s*$", body):
            problem = ("VTY login authentication directive not identified",
                       "AAA new-model is not enabled and the VTY range has no 'login' or 'login local' directive.",
                       "No login directive identified")
        if problem:
            out.append(_f("CISCO-056", problem[0], "High", "Authentication", problem[1],
                "Remote administrative access may not be authenticated as intended.",
                "Apply an approved AAA login method list (or 'login local' with individual accounts) and verify console break-glass access.",
                [block["header"], problem[2]], block["header"]))

    # ---------------------------------------------------------------- SNMP
    community_lines = _lines_matching(lines, r"^\s*snmp-server\s+community\s+\S+")
    rw = [x for x in community_lines if _has(r"\brw\b", x)]
    if rw:
        out.append(_f("CISCO-033", "SNMP community grants read-write access", "High", "SNMP",
            "An SNMP community is configured with read-write privileges.",
            "Anyone obtaining the community value may modify device configuration or state through SNMP.",
            "Remove SNMPv1/v2c read-write communities. Use SNMPv3 authPriv and restrict managers with an ACL.",
            [f"{len(rw)} read-write community statement(s); values withheld"], "global"))

    unrestricted = []
    community_rx = re.compile(r"(?i)^\s*snmp-server\s+community\s+\S+(?:\s+view\s+\S+)?(?:\s+(?:ro|rw))?(?:\s+ipv6\s+\S+)?(?:\s+(\S+))?\s*$")
    for line in community_lines:
        m = community_rx.match(line)
        if not m or not m.group(1):
            unrestricted.append(line)
    if unrestricted:
        out.append(_f("CISCO-034", "SNMP community without source ACL restriction", "Medium", "SNMP",
            f"{len(unrestricted)} SNMP community statement(s) have no source ACL.",
            "SNMP may be reachable from hosts outside the approved monitoring network.",
            "Append a standard ACL to every community ('snmp-server community <c> RO <ACL>') and migrate to SNMPv3 authPriv.",
            [f"{len(unrestricted)} community statement(s) without ACL; community values withheld"], "global"))

    groups = re.findall(r"(?im)^\s*snmp-server\s+group\s+(\S+)\s+v3\s+(noauth|auth|priv)\b", raw)
    # Each (group, security level) pair is a separate SNMP group on IOS: an "auth" entry still admits
    # authNoPriv users even when a "priv" entry with the same name also exists.
    auth_only = sorted({g for g, level in groups if level.lower() == "auth"})
    if auth_only:
        out.append(_f("CISCO-035", "SNMPv3 group does not use privacy (authNoPriv)", "Medium", "SNMP",
            f"SNMPv3 group(s) {', '.join(auth_only)} are configured at the authNoPriv security level.",
            "SNMP management traffic is authenticated but not encrypted.",
            "Configure 'snmp-server group <name> v3 priv' with approved authentication and privacy algorithms.",
            [f"snmp-server group {g} v3 auth" for g in auth_only], "global"))
    noauth = sorted({g for g, level in groups if level.lower() == "noauth"})
    if noauth:
        out.append(_f("CISCO-057", "SNMPv3 group uses noAuthNoPriv", "High", "SNMP",
            f"SNMPv3 group(s) {', '.join(noauth)} use the noauth security level.",
            "SNMPv3 noAuthNoPriv provides neither authentication nor encryption, equivalent to an unprotected community.",
            "Reconfigure the group with 'v3 priv' (authPriv) and remove noauth groups.",
            [f"snmp-server group {g} v3 noauth" for g in noauth], "global"))

    broad_views = _lines_matching(lines, r"^\s*snmp-server\s+view\s+\S+\s+iso\s+included\b")
    if broad_views:
        out.append(_f("CISCO-036", "SNMP view includes the full ISO tree", "Medium", "SNMP",
            "An SNMP view includes the entire ISO OID tree.",
            "Excessive OID visibility can disclose detailed platform, interface, routing and service information.",
            "Define least-privilege SNMP views containing only the OIDs required for monitoring.",
            broad_views, "global"))

    # ---------------------------------------------------------------- NTP and logging
    ntp_servers = _lines_matching(lines, r"^\s*ntp\s+server\b")
    if ntp_servers and not _has(r"^\s*ntp\s+authenticate\b", raw):
        out.append(_f("CISCO-037", "NTP authentication not enabled", "Medium", "Time Synchronization",
            "NTP servers are configured, but 'ntp authenticate' was not identified.",
            "An unauthenticated time source may be spoofed, corrupting log timestamps and certificate validation.",
            "Configure 'ntp authenticate', 'ntp authentication-key', 'ntp trusted-key' and 'key <n>' on each server.",
            ntp_servers[:5], "global"))
    elif ntp_servers:
        unkeyed = [x for x in ntp_servers if not _has(r"\bkey\s+\d+", x)]
        if unkeyed:
            out.append(_f("CISCO-037", "NTP server configured without an authentication key", "Medium", "Time Synchronization",
                "'ntp authenticate' is enabled, but one or more NTP servers are not bound to a key.",
                "Unkeyed associations may not be authenticated as intended.",
                "Add 'key <n>' to every 'ntp server' statement and mark the key as trusted.",
                unkeyed[:5], "global"))

    if ntp_servers and not _has(r"^\s*ntp\s+access-group\b", raw):
        out.append(_f("CISCO-038", "NTP access-group restriction not identified", "Low", "Time Synchronization",
            "NTP servers are configured, but no 'ntp access-group' statement was identified.",
            "The device may answer NTP control/query requests from broader sources than intended.",
            "Configure 'ntp access-group peer|serve|serve-only|query-only <ACL>' as appropriate.",
            ntp_servers[:5], "global"))

    if _has(r"^\s*logging\s+(?:host|\d|buffered|trap)\b", raw) and not _has(r"^\s*service\s+timestamps\s+log\s+datetime\b", raw):
        out.append(_f("CISCO-039", "Syslog timestamps are not configured with date and time", "Low", "Logging",
            "Logging is configured, but 'service timestamps log datetime' was not identified.",
            "Event records may be difficult to correlate across devices and incident timelines.",
            "Configure 'service timestamps log datetime msec localtime show-timezone' (or the approved standard).",
            ["Logging directives found; 'service timestamps log datetime' not present"], "global"))

    console_debug = _lines_matching(lines, r"^\s*logging\s+console\s+(?:debugging|7)\b")
    if console_debug:
        out.append(_f("CISCO-040", "Console logging set to debugging level", "Low", "Logging",
            "Console logging is configured at debugging level.",
            "Excessive console logging can degrade the device and expose detailed event information.",
            "Set console logging to an approved severity (e.g. 'logging console critical') or disable it.",
            console_debug, "global"))

    if _has(r"^\s*no\s+logging\s+on\b", raw):
        out.append(_f("CISCO-041", "Logging globally disabled", "High", "Logging",
            "The configuration explicitly disables logging ('no logging on').",
            "Security and operational events are not available for detection, investigation or audit.",
            "Enable logging ('logging on') with local buffering and a protected remote destination.",
            _lines_matching(lines, r"^\s*no\s+logging\s+on\b"), "global"))

    # ---------------------------------------------------------------- interfaces
    # Proxy ARP and ICMP redirects are ENABLED by default on routed interfaces.
    routed = {b["header"] for b in _routed_interfaces(cfg)}
    proxy, redirects = [], []
    for block in blocks(cfg, r"^interface\s+"):
        body = "\n".join(block["lines"])
        if _has(r"^\s*ip\s+proxy-arp\b", body) or (block["header"] in routed and not _has(r"^\s*no\s+ip\s+proxy-arp\b", body)):
            proxy.append(block["header"] + (" (explicit 'ip proxy-arp')" if _has(r"^\s*ip\s+proxy-arp\b", body) else " (default: enabled)"))
        if _has(r"^\s*ip\s+redirects\b", body) or (block["header"] in routed and not _has(r"^\s*no\s+ip\s+redirects\b", body)):
            redirects.append(block["header"] + (" (explicit 'ip redirects')" if _has(r"^\s*ip\s+redirects\b", body) else " (default: enabled)"))
        if _has(r"^\s*ip\s+directed-broadcast\b", body):
            out.append(_f("CISCO-044", "IP directed broadcasts enabled on interface", "Medium", "IPv4 Hardening",
                f"Directed broadcasts are explicitly enabled on '{block['header']}'.",
                "Directed broadcast traffic can be abused for amplification (e.g. smurf attacks).",
                "Configure 'no ip directed-broadcast' unless a documented requirement exists.",
                [block["header"], "ip directed-broadcast"], block["header"]))
        if _has(r"^\s*switchport\s+mode\s+trunk\b", body):
            native = re.search(r"(?im)^\s*switchport\s+trunk\s+native\s+vlan\s+(\d+)", body)
            allowed = re.search(r"(?im)^\s*switchport\s+trunk\s+allowed\s+vlan\s+(.+)$", body)
            if native and native.group(1) == "1":
                out.append(_f("CISCO-045", "Trunk uses default native VLAN 1", "Medium", "Layer 2 Security",
                    f"Trunk '{block['header']}' explicitly uses native VLAN 1.",
                    "Use of the default native VLAN increases VLAN-hopping and segmentation risk.",
                    "Use a dedicated unused native VLAN and align both ends of the trunk.",
                    [block["header"], native.group(0).strip()], block["header"]))
            if not allowed or re.search(r"(?i)\ball\b", allowed.group(1)):
                out.append(_f("CISCO-046", "Trunk VLAN allow-list is unrestricted or not identified", "Medium", "Layer 2 Security",
                    f"Trunk '{block['header']}' does not show a restrictive allowed-VLAN list.",
                    "Unnecessary VLANs may traverse the trunk, increasing lateral-movement exposure.",
                    "Allow only required VLAN IDs ('switchport trunk allowed vlan <list>') on both ends.",
                    [block["header"], allowed.group(0).strip() if allowed else "No allowed-VLAN statement found"], block["header"]))
        if _has(r"^\s*switchport\s+mode\s+dynamic\s+(?:auto|desirable)\b", body):
            out.append(_f("CISCO-047", "Dynamic Trunking Protocol negotiation enabled", "Medium", "Layer 2 Security",
                f"Interface '{block['header']}' uses dynamic auto/desirable switchport mode.",
                "Dynamic trunk negotiation can allow unintended trunk formation with a connected device.",
                "Configure access or trunk mode explicitly and add 'switchport nonegotiate'.",
                [block["header"]] + [x for x in block["lines"] if _has(r"switchport\s+mode\s+dynamic", x)], block["header"]))
    if proxy:
        out.append(_f("CISCO-042", "Proxy ARP not disabled on routed interfaces", "Low", "IPv4 Hardening",
            f"Proxy ARP is active on {len(proxy)} interface(s). It is enabled by default on routed interfaces unless 'no ip proxy-arp' is configured.",
            "The router may answer ARP on behalf of other hosts, extending layer-2 trust across subnet boundaries.",
            "Configure 'no ip proxy-arp' on each routed interface where it is not required.",
            _listing(proxy, "interface(s)"), "interfaces"))
    if redirects:
        out.append(_f("CISCO-043", "ICMP redirects not disabled on routed interfaces", "Low", "IPv4 Hardening",
            f"ICMP redirects are active on {len(redirects)} interface(s). They are enabled by default unless 'no ip redirects' is configured.",
            "Hosts may be influenced to use alternate next hops, and the device discloses routing information.",
            "Configure 'no ip redirects' on each routed interface.",
            _listing(redirects, "interface(s)"), "interfaces"))

    # ---------------------------------------------------------------- discovery / L2 globals
    lldp = _lines_matching(lines, r"^\s*lldp\s+run\b")
    if lldp:
        out.append(_f("CISCO-048", "LLDP enabled globally", "Low", "Network Discovery",
            "Link Layer Discovery Protocol is enabled globally.",
            "Neighbor and topology information may be disclosed to connected devices.",
            "Configure 'no lldp run' or disable LLDP on untrusted interfaces ('no lldp transmit').",
            lldp, "global"))

    if _has(r"^\s*spanning-tree\s+portfast\s+default\b", raw) and not (
            _has(r"^\s*spanning-tree\s+portfast\s+bpduguard\s+default\b", raw)
            or _has(r"^\s*spanning-tree\s+bpduguard\s+enable\b", raw)):
        out.append(_f("CISCO-049", "PortFast default configured without BPDU Guard", "Medium", "Layer 2 Security",
            "PortFast is enabled by default on access ports, but no global or interface BPDU Guard protection was identified.",
            "An edge port receiving unexpected BPDUs may alter the spanning-tree topology.",
            "Configure 'spanning-tree portfast bpduguard default'.",
            ["spanning-tree portfast default", "No BPDU Guard directive identified"], "global"))

    vtp = _lines_matching(lines, r"^\s*vtp\s+version\s+[12]\b")
    if vtp:
        out.append(_f("CISCO-050", "Legacy VTP version configured", "Medium", "Layer 2 Security",
            "VTP version 1 or 2 is configured.",
            "Legacy VTP may propagate unintended VLAN database changes across a domain and lacks VTPv3 primary-server protection.",
            "Use 'vtp mode transparent'/'off', or VTPv3 with a protected primary server.",
            vtp, "global"))

    access_ports = blocks(cfg, r"^interface\s+")
    has_access = any(_has(r"^\s*switchport\s+mode\s+access\b", "\n".join(b["lines"])) for b in access_ports)
    if has_access and not _has(r"^\s*ip\s+dhcp\s+snooping\b", raw):
        out.append(_f("CISCO-051", "DHCP snooping not enabled on access-switch configuration", "Medium", "Layer 2 Security",
            "Access switchports are configured, but DHCP snooping is not enabled.",
            "Rogue DHCP servers may provide unauthorized network configuration to clients.",
            "Enable 'ip dhcp snooping' and 'ip dhcp snooping vlan <list>', trusting only DHCP uplinks.",
            ["Access switchports found; no 'ip dhcp snooping' directive"], "global"))

    if _has(r"^\s*ip\s+dhcp\s+snooping\b", raw) and not _has(r"^\s*ip\s+arp\s+inspection\s+vlan\b", raw):
        out.append(_f("CISCO-052", "Dynamic ARP Inspection not enabled", "Low", "Layer 2 Security",
            "DHCP snooping is configured, but Dynamic ARP Inspection is not enabled on any VLAN.",
            "ARP spoofing protections are incomplete for VLANs that rely on DHCP snooping bindings.",
            "Enable 'ip arp inspection vlan <list>' on user VLANs with trusted uplink exceptions.",
            ["ip dhcp snooping present; no 'ip arp inspection vlan' directive"], "global"))

    if vty_blocks and not _has(r"^\s*login\s+block-for\b", raw):
        out.append(_f("CISCO-053", "Login failure throttling not configured", "Low", "Authentication",
            "VTY lines exist, but no 'login block-for' directive was identified.",
            "Repeated login attempts are not rate-limited by the device.",
            "Configure 'login block-for <seconds> attempts <n> within <seconds>' and an optional quiet-mode ACL.",
            ["VTY lines present; no 'login block-for' directive"], "global"))

    if aaa["new_model"] and not _has(r"^\s*aaa\s+authorization\s+exec\b", raw):
        out.append(_f("CISCO-054", "AAA EXEC authorization not configured", "Medium", "Authentication",
            "AAA new-model is enabled, but no 'aaa authorization exec' method list was identified.",
            "Authenticated users may not receive centrally controlled privilege levels.",
            "Configure 'aaa authorization exec default group <server-group> local' with a tested fallback.",
            ["aaa new-model present; no 'aaa authorization exec' statement"], "global"))

    return out
