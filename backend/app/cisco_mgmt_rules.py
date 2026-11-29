"""Cisco IOS / IOS XE management-plane, credential and hygiene checks (CISCO-069 … CISCO-083).

Credential strength is evaluated in memory only. Reversible type 7 values are
decoded to measure length and character classes; the plaintext is never
stored, logged, returned or written into a finding.
"""
from __future__ import annotations

import ipaddress
import re

from .cisco_extended import aaa_state, blocks, ssh_in_use
from .cisco_routing import ipv4_interfaces
from .models import Finding
from .parser import ParsedConfig

_TYPE7_XLAT = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"
WEAK_COMMUNITIES = {"public", "private", "cisco", "community", "snmp", "snmpd", "admin", "secret", "monitor",
                    "manager", "network", "read", "write", "test", "default", "router", "switch", "system"}


def _f(rule_id, title, severity, category, description, impact, recommendation, evidence, section):
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category, description=description,
                   impact=impact, recommendation=recommendation, evidence=[str(x) for x in evidence[:30]], section=section)


def decode_type7(value: str) -> str | None:
    """Decode a Cisco type 7 string. Used only to assess strength; never surfaced."""
    try:
        if len(value) < 4 or len(value) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", value[2:]) or not value[:2].isdigit():
            return None
        seed = int(value[:2])
        return "".join(chr(int(value[i:i + 2], 16) ^ ord(_TYPE7_XLAT[(seed + (i - 2) // 2) % len(_TYPE7_XLAT)]))
                       for i in range(2, len(value), 2))
    except (ValueError, IndexError):
        return None


def weakness(secret: str, minimum: int = 12) -> str | None:
    classes = sum(bool(re.search(p, secret)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(secret) < minimum:
        return f"shorter than {minimum} characters"
    if classes < 3:
        return "uses fewer than three character classes"
    return None


# (label, regex with groups: type, value)
_SECRET_SOURCES = [
    ("BGP neighbor {ctx} password", re.compile(r"(?i)^neighbor\s+(\S+)\s+password\s+(?:(\d)\s+)?(\S+)")),
    ("key chain key-string", re.compile(r"(?i)^key-string\s+(?:(\d)\s+)?(\S+)")),
    ("TACACS+/RADIUS shared key", re.compile(r"(?i)^(?:tacacs-server|radius-server)\s+(?:host\s+\S+.*\s)?key\s+(?:(\d)\s+)?(\S+)")),
    ("AAA server key", re.compile(r"(?i)^key\s+(?:(\d)\s+)?(\S+)\s*$")),
    ("OSPF message-digest key", re.compile(r"(?i)^ip\s+ospf\s+message-digest-key\s+\d+\s+md5\s+(?:(\d)\s+)?(\S+)")),
    ("OSPF authentication key", re.compile(r"(?i)^ip\s+ospf\s+authentication-key\s+(?:(\d)\s+)?(\S+)")),
]


def _secret_inventory(cfg: ParsedConfig) -> list[dict]:
    items = []
    for block in cfg.metadata.get("ios_blocks", []):
        header = block["header"]
        in_server = re.match(r"(?i)^(tacacs|radius)\s+server\b", header) is not None
        for line in [header] + block["lines"]:
            for label, rx in _SECRET_SOURCES:
                m = rx.match(line)
                if not m:
                    continue
                if label == "AAA server key" and not in_server:
                    continue
                groups = m.groups()
                if label.startswith("BGP"):
                    ctx, typ, value = groups
                    label_text = label.format(ctx=ctx)
                else:
                    typ, value = groups
                    if label == "key chain key-string":
                        label_text = f"Key string in {header}"
                    elif label in ("AAA server key",) or label.startswith("OSPF"):
                        label_text = f"{label} under {header}"
                    else:
                        label_text = label
                items.append({"label": label_text, "type": typ or "0", "value": value, "line": header})
                break
        m = re.match(r"(?i)^ntp\s+authentication-key\s+(\d+)\s+\S+\s+(\S+)(?:\s+(\d))?", header)
        if m:
            items.append({"label": f"NTP authentication key {m.group(1)}", "type": m.group(3) or "0", "value": m.group(2), "line": header})
    return items


def audit_cisco_management(cfg: ParsedConfig) -> list[Finding]:
    raw = cfg.raw
    lines = cfg.lines
    out: list[Finding] = []
    aaa = aaa_state(raw)
    vty = blocks(cfg, r"^line\s+vty\b")
    interfaces = ipv4_interfaces(cfg)

    # SSH negotiation timeout default (120 s) when SSH is in use and no explicit value is configured.
    if ssh_in_use(cfg) and not re.search(r"(?im)^\s*ip\s+ssh\s+time-out\b", raw):
        out.append(_f("CISCO-026", "SSH negotiation timeout left at the 120-second default", "Low", "Management Access",
            "SSH is in use but 'ip ssh time-out' is not configured, so the platform default of 120 seconds applies.",
            "Long negotiation windows allow more concurrent unauthenticated sessions and slower brute-force attempts.",
            "Configure 'ip ssh time-out 60' (or lower) and 'ip ssh authentication-retries 3'.",
            ["'ip ssh time-out' not present (platform default: 120 seconds)"], "global"))

    # ---------------------------------------------------------------- credentials
    secrets = _secret_inventory(cfg)
    reversible = [s for s in secrets if s["type"] == "7"]
    plaintext = [s for s in secrets if s["type"] == "0"]
    if reversible or plaintext:
        out.append(_f("CISCO-075", "Shared secrets stored with reversible or no encryption", "Medium", "Authentication",
            f"{len(reversible)} shared secret(s) use type 7 and {len(plaintext)} are stored in clear text. Type 7 is a reversible "
            "encoding that public tools decode instantly; anyone holding a configuration backup holds these keys.",
            "Routing, AAA and time-source keys can be recovered from backups, tickets or audit reports and used to impersonate peers or servers.",
            "Where supported use type 6 (AES) encryption ('key config-key password-encrypt' + 'password encryption aes'), "
            "rotate the exposed keys, and treat existing backups as sensitive.",
            [f"{s['label']}: type {s['type']} (value withheld)" for s in reversible + plaintext], "credentials"))
    weak = []
    for s in secrets:
        value = decode_type7(s["value"]) if s["type"] == "7" else (s["value"] if s["type"] == "0" else None)
        if value:
            reason = weakness(value)
            if reason:
                weak.append(f"{s['label']}: {reason} (value withheld)")
    if weak:
        out.append(_f("CISCO-074", "Weak routing, AAA or time-source keys", "Medium", "Authentication",
            f"{len(weak)} shared key(s) do not meet a minimum strength of 12 characters with at least three character classes.",
            "Short or simple keys can be brute-forced offline from captured protocol exchanges (for example MD5-authenticated BGP or OSPF).",
            "Replace each key with a long random value (20+ characters) and rotate it on both peers.",
            sorted(set(weak)), "credentials"))

    # ---------------------------------------------------------------- local account policy
    users = re.findall(r"(?im)^\s*username\s+(\S+)", raw)
    if users:
        m = re.search(r"(?im)^\s*aaa\s+local\s+authentication\s+attempts\s+max-fail\s+(\d+)", raw)
        if not m or int(m.group(1)) > 5:
            out.append(_f("CISCO-072", "No lockout for failed local logins", "Low", "Authentication",
                ("'aaa local authentication attempts max-fail' is not configured" if not m else f"Local accounts lock only after {m.group(1)} failures")
                + f"; {len(set(users))} local account(s) exist.",
                "Local (fallback/break-glass) accounts can be brute-forced without the account ever locking.",
                "Configure 'aaa local authentication attempts max-fail 5' (or lower) together with 'login block-for'.",
                [f"Local user: {u}" for u in sorted(set(users))[:10]], "global"))
        policies = re.findall(r"(?im)^\s*aaa\s+common-criteria\s+policy\s+(\S+)", raw)
        applied = re.findall(r"(?im)^\s*username\s+\S+.*\bcommon-criteria-policy\s+(\S+)", raw)
        unapplied = [u for u in sorted(set(users)) if not re.search(rf"(?im)^\s*username\s+{re.escape(u)}\b.*\bcommon-criteria-policy\b", raw)]
        if unapplied:
            out.append(_f("CISCO-073", "Password policy not applied to local accounts", "Low", "Authentication",
                (f"Password policy {', '.join(policies)} is defined but not attached to {len(unapplied)} local account(s)."
                 if policies else f"No 'aaa common-criteria policy' exists for {len(unapplied)} local account(s).")
                + " Complexity, history and lifetime are therefore not enforced for them.",
                "Local credentials may be simple, reused or never changed.",
                "Define an 'aaa common-criteria policy' (length, character classes, lifetime) and attach it with "
                "'username <name> common-criteria-policy <policy> secret <value>'.",
                [f"Local user without policy: {u}" for u in unapplied] + [f"Defined policy: {p}" for p in policies], "global"))

    # ---------------------------------------------------------------- VTY outbound
    vty_out = []
    for b in vty:
        transport = next((l for l in b["lines"] if re.match(r"(?i)^transport\s+output\b", l)), None)
        out_acl = any(re.match(r"(?i)^access-class\s+\S+\s+out\b", l) for l in b["lines"])
        if transport and re.search(r"(?i)\b(all|telnet|rlogin)\b", transport):
            vty_out.append(f"{b['header']}: '{transport}'" + ("" if out_acl else " with no outbound access-class"))
    if vty_out:
        out.append(_f("CISCO-071", "VTY lines allow unrestricted or clear-text outbound sessions", "Low", "Management Access",
            "Administrative lines permit outbound Telnet or all protocols from the device.",
            "A user on the device can pivot to other systems, including over clear-text Telnet, and the device can be used to mask the source of an attack.",
            "Set 'transport output ssh' (or 'none') on VTY lines and apply 'access-class <ACL> out' to restrict reachable targets.",
            vty_out, "line vty"))

    # ---------------------------------------------------------------- NTP control queries
    ntp_groups = re.findall(r"(?im)^\s*ntp\s+access-group\s+(?:ipv4\s+)?(peer|serve|query-only)\s+(\S+)", raw)
    if ntp_groups:
        out.append(_f("CISCO-070", "NTP access groups permit control queries", "Low", "Time Synchronization",
            "'peer', 'serve' and 'query-only' NTP access groups allow NTP control (mode 6) queries from the matched hosts.",
            "NTP control queries disclose peers, configuration and system variables, and have a history of amplification and DoS abuse.",
            "Use 'ntp access-group peer' only for configured time servers and 'serve-only' for clients; remove 'query-only' unless monitoring requires it.",
            [f"ntp access-group {kind} {acl}" for kind, acl in ntp_groups], "global"))

    # ---------------------------------------------------------------- SNMP
    communities = re.findall(r"(?im)^\s*snmp-server\s+community\s+(\S+)(.*)$", raw)
    no_view = [c for c, rest in communities if not re.search(r"(?i)\bview\s+\S+", rest)]
    if no_view:
        out.append(_f("CISCO-076", "SNMP community without a restricted view", "Low", "SNMP",
            f"{len(no_view)} SNMP community statement(s) have no view, giving access to the full default MIB.",
            "Anyone with the community string can read the entire MIB, including interface, routing and system details.",
            "Assign a least-privilege view to each community ('snmp-server community <c> view <view> RO <acl>') or migrate to SNMPv3.",
            [f"{len(no_view)} community statement(s) without view; values withheld"], "global"))
    weak_comm = [c for c, _ in communities
                 if len(c) < 12 or c.lower() in WEAK_COMMUNITIES or re.search(r"(?i)snmp|public|private", c)]
    if weak_comm:
        out.append(_f("CISCO-078", "Weak SNMP community string", "Low", "SNMP",
            f"{len(weak_comm)} community string(s) are shorter than 12 characters, a common default, or contain a predictable word such as 'snmp'.",
            "Weak community strings are guessed by every SNMP scanner and give access to device information (or configuration, if read-write).",
            "Replace with long random community strings, restrict them with ACLs and views, and migrate to SNMPv3 authPriv.",
            [f"{len(weak_comm)} weak community string(s); values withheld"], "global"))
    if any(re.search(r"(?i)\brw\b", rest) for _, rest in communities) and not re.search(r"(?im)^\s*snmp-server\s+tftp-server-list\b", raw):
        out.append(_f("CISCO-077", "No SNMP TFTP server list with a read-write community", "Low", "SNMP",
            "A read-write SNMP community exists but 'snmp-server tftp-server-list' is not configured.",
            "With the community string, an attacker can make the device copy its configuration to an arbitrary TFTP server.",
            "Configure 'snmp-server tftp-server-list <ACL>' limited to approved TFTP servers, or remove read-write SNMP.",
            ["read-write community present; no tftp-server-list"], "global"))

    # ---------------------------------------------------------------- banners
    if re.search(r"(?im)^\s*banner\s+(?:motd|login)\b", raw) and not re.search(r"(?im)^\s*banner\s+exec\b", raw):
        out.append(_f("CISCO-079", "No post-login (exec) banner", "Informational", "Access Control",
            "A pre-login banner exists, but no 'banner exec' is shown after authentication.",
            "Authenticated administrators are not reminded of acceptable-use and change-control obligations.",
            "Configure 'banner exec' with the change-control and acceptable-use notice.",
            ["banner motd/login present; banner exec not present"], "global"))

    # ---------------------------------------------------------------- interfaces
    parents = {i["name"].rsplit(".", 1)[0] for i in interfaces if "." in i["name"]}   # interfaces with subinterfaces
    unused = []
    no_filter = []
    for iface in interfaces:
        body = "\n".join(iface["lines"])
        has_children = iface["name"] in parents
        if (not iface["shutdown"] and iface["ip"] is None and not iface["switchport"] and not has_children
                and not re.search(r"(?im)^ip\s+unnumbered\b", body) and not re.search(r"(?im)^(?:channel-group|service-policy|encapsulation|ip\s+address\s+(?:dhcp|negotiated))", body)):
            unused.append(f"interface {iface['name']} (no address, not shut down)")
        if (not iface["shutdown"] and iface["ip"] is not None and not iface["loopback"] and not iface["vrf"]
                and not re.search(r"(?im)^ip\s+access-group\s+\S+\s+in\b", body)):
            no_filter.append(f"interface {iface['name']} ({ipaddress.IPv4Address(iface['ip'])})")
    if unused:
        out.append(_f("CISCO-080", "Unused interfaces not administratively shut down", "Informational", "Interfaces",
            f"{len(unused)} interface(s) have no addressing or role but are not shut down.",
            "Enabled but unused interfaces can be connected or repurposed without a configuration change.",
            "Shut down unused interfaces ('shutdown') and describe their reserved purpose.",
            unused, "interfaces"))
    if no_filter:
        out.append(_f("CISCO-069", "Routed interfaces without an inbound ACL", "Informational", "Network Filtering",
            f"{len(no_filter)} active routed interface(s) have no inbound IPv4 ACL.",
            "Traffic entering on these interfaces is not filtered by the device; this is acceptable only where filtering is enforced elsewhere by design.",
            "Confirm the design intent; apply inbound ACLs (or infrastructure ACLs/CoPP) where the interface faces a lower-trust zone.",
            no_filter, "interfaces"))

    # ---------------------------------------------------------------- route-map hygiene
    defined_maps = sorted({m.group(1) for m in re.finditer(r"(?im)^\s*route-map\s+(\S+)\s+(?:permit|deny)\b", raw)})
    used = set()
    for line in lines:
        s = line.strip()
        if re.match(r"(?i)^route-map\s+\S+\s+(?:permit|deny)\b", s):
            continue
        for m in re.finditer(r"(?i)\broute-map\s+(\S+)", s):
            used.add(m.group(1))
        m = re.match(r"(?i)^ip\s+policy\s+route-map\s+(\S+)", s)
        if m:
            used.add(m.group(1))
    unused_maps = [m for m in defined_maps if m not in used]
    if unused_maps:
        out.append(_f("CISCO-083", "Route-maps defined but not applied", "Informational", "Configuration Hygiene",
            f"{len(unused_maps)} route-map(s) are not referenced by any routing process, interface policy or feature.",
            "Unused routing policy obscures the effective configuration and can be applied by mistake.",
            "Remove unused route-maps through change control after confirming they are not needed.",
            [f"route-map {m}" for m in unused_maps], "route-maps"))
    return out
