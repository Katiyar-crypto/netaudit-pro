"""Remediation advice and per-device scripts.

Commands are built from templates filled only with names taken from the finding (interfaces, VTY ranges,
ACL names, users). Secrets are never filled in: placeholders such as <NEW-STRONG-SECRET> are used.

None of these templates has been validated on a device by NetAudit, so every advice item says
`validated: False`. Commands that can lock an administrator out (VTY, AAA, management ACLs, enable secret,
FortiGate admin access) are flagged `lockout_risk` and are commented out in generated scripts.
"""
from __future__ import annotations

import re

from .models import Finding
from .parser import FORTIGATE

_IFACE = re.compile(r"\binterface\s+([A-Za-z][\w\-/.:]*\d)", re.I)
_VTY = re.compile(r"\bline\s+vty\s+\d+(?:\s+\d+)?", re.I)
_ACL = re.compile(r"^ip\s+access-list\s+(?:standard|extended)\s+(\S+)", re.I)
_USER = re.compile(r"Local user(?: without policy)?:\s*(\S+)", re.I)


def _interfaces(f: Finding) -> list[str]:
    names = []
    for text in [f.section, *f.evidence]:
        for m in _IFACE.finditer(text or ""):
            if m.group(1) not in names:
                names.append(m.group(1))
    return names[:50]


def _vtys(f: Finding) -> list[str]:
    found = []
    for text in [f.section, *f.evidence]:
        for m in _VTY.finditer(text or ""):
            v = " ".join(m.group(0).lower().split())
            if v not in found:
                found.append(v)
    return found or ["line vty 0 15"]


def _per_interface(f: Finding, *commands: str) -> list[str]:
    out = []
    for name in _interfaces(f) or ["<interface>"]:
        out.append(f"interface {name}")
        out.extend(f" {c}" for c in commands)
    return out


def _per_vty(f: Finding, *commands: str) -> list[str]:
    out = []
    for v in _vtys(f):
        out.append(v)
        out.extend(f" {c}" for c in commands)
    return out


# rule_id -> (summary, command builder, lockout risk, caution)
TEMPLATES: dict[str, tuple] = {
    "CISCO-001": ("Allow only SSH on VTY lines.", lambda f: _per_vty(f, "transport input ssh"), True,
                  "Confirm SSH works (ip ssh version 2, RSA key, local or AAA login) from a second session before removing Telnet."),
    "CISCO-055": ("Restrict VTY transport to SSH.", lambda f: _per_vty(f, "transport input ssh"), True,
                  "Confirm SSH access works before applying."),
    "CISCO-002": ("Disable the clear-text HTTP server.", lambda f: ["no ip http server"], False,
                  "If web management is needed, use 'ip http secure-server' with 'ip http access-class'."),
    "CISCO-003": ("Remove SNMPv1/v2c communities and use SNMPv3 with authentication and privacy.",
                  lambda f: ["no snmp-server community <community-name>",
                             "snmp-server group <GROUP> v3 priv access <SNMP-ACL>",
                             "snmp-server user <USER> <GROUP> v3 auth sha <AUTH-SECRET> priv aes 128 <PRIV-SECRET>"], False,
                  "Update monitoring systems to SNMPv3 before removing the community."),
    "CISCO-004": ("Enable password encryption for type 0 secrets.", lambda f: ["service password-encryption"], False,
                  "This only obscures passwords (type 7); also replace them with type 8/9 secrets."),
    "CISCO-005": ("Configure a login banner.", lambda f: ["banner login ^C", "Authorised access only. Activity may be monitored and recorded.", "^C"], False, None),
    "CISCO-079": ("Configure an exec banner.", lambda f: ["banner exec ^C", "Authorised use only.", "^C"], False, None),
    "CISCO-006": ("Send logs to a central syslog server.", lambda f: ["logging host <SYSLOG-SERVER-IP>", "logging trap informational"], False, None),
    "CISCO-007": ("Configure time synchronisation.", lambda f: ["ntp server <NTP-SERVER-IP>"], False, None),
    "CISCO-008": ("Disable CDP globally (or per untrusted interface).", lambda f: ["no cdp run"], False,
                  "Some IP phones and management tools depend on CDP; disable per interface instead if so."),
    "CISCO-010": ("Restrict VTY access to a management ACL.",
                  lambda f: ["ip access-list standard MGMT-ACCESS", " permit <MGMT-SUBNET> <WILDCARD>", " deny any log",
                             *_per_vty(f, "access-class MGMT-ACCESS in")], True,
                  "Make sure your own source address is permitted before applying."),
    "CISCO-015": ("Enable AAA.", lambda f: ["aaa new-model", "aaa authentication login default local"], True,
                  "Enabling AAA changes login behaviour on every line; keep a console session open and a local admin account ready."),
    "CISCO-017": ("Configure an enable secret using a strong hash.", lambda f: ["enable algorithm-type scrypt secret <NEW-STRONG-SECRET>"], True,
                  "'algorithm-type scrypt' needs IOS 15.3(3)M / IOS XE 3.10 or later; older releases use 'enable secret'."),
    "CISCO-018": ("Remove the legacy enable password.", lambda f: ["no enable password"], True,
                  "Configure 'enable secret' first, otherwise privileged mode may become unreachable."),
    "CISCO-022": ("Disable IP source routing.", lambda f: ["no ip source-route"], False, None),
    "CISCO-023": ("Disable legacy small servers and Finger.", lambda f: ["no service tcp-small-servers", "no service udp-small-servers", "no ip finger"], False, None),
    "CISCO-024": ("Disable the BOOTP server.", lambda f: ["no ip bootp server"], False, None),
    "CISCO-025": ("Enforce SSH version 2.", lambda f: ["ip ssh version 2"], True, "SSHv1-only clients will be refused."),
    "CISCO-026": ("Shorten SSH negotiation timeout and retries.", lambda f: ["ip ssh time-out 60", "ip ssh authentication-retries 3"], False, None),
    "CISCO-033": ("Remove read-write SNMP communities.", lambda f: ["no snmp-server community <community-name> RW"], False,
                  "Use SNMPv3 users for any required write access."),
    "CISCO-037": ("Authenticate NTP.", lambda f: ["ntp authentication-key 1 md5 <NTP-KEY>", "ntp trusted-key 1", "ntp authenticate",
                                                   "ntp server <NTP-SERVER-IP> key 1"], False,
                  "Use a stronger algorithm (for example hmac-sha2-256) where your release and NTP servers support it."),
    "CISCO-039": ("Timestamp logs with date and time.", lambda f: ["service timestamps log datetime msec localtime show-timezone",
                                                                    "service timestamps debug datetime msec localtime show-timezone"], False, None),
    "CISCO-040": ("Lower console logging verbosity.", lambda f: ["logging console informational"], False, None),
    "CISCO-041": ("Enable logging.", lambda f: ["logging on"], False, None),
    "CISCO-042": ("Disable proxy ARP on routed interfaces.", lambda f: _per_interface(f, "no ip proxy-arp"), False,
                  "Check that no hosts rely on proxy ARP (for example hosts with wrong masks) before applying."),
    "CISCO-043": ("Disable ICMP redirects on routed interfaces.", lambda f: _per_interface(f, "no ip redirects"), False, None),
    "CISCO-044": ("Disable directed broadcasts.", lambda f: _per_interface(f, "no ip directed-broadcast"), False, None),
    "CISCO-045": ("Move the trunk native VLAN off VLAN 1.", lambda f: _per_interface(f, "switchport trunk native vlan <UNUSED-VLAN>"), False,
                  "The native VLAN must match on both ends of the trunk."),
    "CISCO-046": ("Limit VLANs allowed on trunks.", lambda f: _per_interface(f, "switchport trunk allowed vlan <VLAN-LIST>"), False,
                  "Removing a VLAN from a trunk interrupts its traffic."),
    "CISCO-047": ("Disable DTP negotiation.", lambda f: _per_interface(f, "switchport nonegotiate"), False, None),
    "CISCO-048": ("Disable LLDP globally (or per untrusted interface).", lambda f: ["no lldp run"], False, None),
    "CISCO-049": ("Enable BPDU Guard with PortFast default.", lambda f: ["spanning-tree portfast bpduguard default"], False, None),
    "CISCO-053": ("Throttle repeated failed logins.", lambda f: ["login block-for 120 attempts 5 within 60"], False,
                  "Consider 'login quiet-mode access-class <MGMT-ACL>' so the management station is not blocked."),
    "CISCO-072": ("Lock local accounts after repeated failures.", lambda f: ["aaa local authentication attempts max-fail 5"], True,
                  "Locked accounts need 'clear aaa local user lockout'; keep console access."),
    "CISCO-080": ("Shut down unused interfaces.", lambda f: _per_interface(f, "shutdown"), False, "Confirm each interface is really unused."),
    "FGT-001": ("Remove insecure administrative protocols from interfaces.",
                lambda f: ["config system interface",
                           *[x for port in (_interfaces(f) or ["<PORT>"]) for x in (f' edit "{port}"', "  set allowaccess ping https ssh", " next")],
                           "end"], True,
                "'set allowaccess' replaces the whole list: add back any other protocol the port needs (for example fgfm or snmp). Keep one secure management path reachable."),
    "FGT-002": ("Replace SNMP communities with SNMPv3 users.", lambda f: ["config system snmp community", " delete <COMMUNITY-ID>", "end"], False, None),
    "FGT-004": ("Send logs to a central collector.", lambda f: ["config log syslogd setting", " set status enable", " set server <SYSLOG-SERVER-IP>", "end"], False, None),
    "FGT-005": ("Enable NTP synchronisation.", lambda f: ["config system ntp", " set ntpsync enable", "end"], False, None),
    "FGT-007": ("Log traffic on accept policies.", lambda f: ["config firewall policy", " edit <POLICY-ID>", "  set logtraffic all", " next", "end"], False, None),
    "CISCO-085": ("Log configuration changes.", lambda f: ["archive", " log config", "  logging enable", "  notify syslog contenttype plaintext",
                                                           "  hidekeys"], False, None),
    "CISCO-086": ("Enable TCP keepalives.", lambda f: ["service tcp-keepalives-in", "service tcp-keepalives-out"], False, None),
    "CISCO-087": ("Replace default passwords with strong secrets.", lambda f: ["enable secret <STRONG-SECRET>", "no enable password",
                  "username <USER> privilege <N> secret <STRONG-SECRET>", "line vty 0 4", " no password", " login local"], True,
                  "Keep a console session open until you have logged in with the new credentials."),
    "FGT-017": ("Enable the administrator password policy.", lambda f: ["config system password-policy", " set status enable",
                " set apply-to admin-password", " set minimum-length 14", " set min-lower-case-letter 1", " set min-upper-case-letter 1",
                " set min-non-alphanumeric 1", " set min-number 1", " set expire-status enable", "end"], False, "Existing passwords are checked at their next change."),
    "FGT-018": ("Enable the pre-login banner.", lambda f: ["config system global", " set pre-login-banner enable", "end"], False,
                "Edit the text under 'config system replacemsg admin pre_admin-disclaimer-text'."),
    "FGT-019": ("Strengthen administrator lockout.", lambda f: ["config system global", " set admin-lockout-threshold 3",
                " set admin-lockout-duration 900", "end"], False, None),
    "FGT-014": ("Move or delete the policy that never applies.", lambda f: ["config firewall policy", " move <LATER-POLICY-ID> before <EARLIER-POLICY-ID>", "end"], True,
                "Moving an accept above a deny opens the traffic the deny blocked. Check hit counts first."),
    "GEN-004": ("Upgrade to a release the vendor still supports.", lambda f: [], False,
                "Follow the vendor's upgrade path and test the new release in a change window; check hardware support first."),
    "GEN-005": ("Plan the upgrade to a supported release.", lambda f: [], False,
                "Follow the vendor's upgrade path; LTS releases are supported longest."),
    "FGT-020": ("State the intended action for the overlap.", lambda f: ["config firewall policy", " edit 0", "  # narrower policy for the overlap",
                 " next", "end", "# then move it above both: config firewall policy / move <NEW-ID> before <EARLIER-POLICY-ID>"], True,
                 "Moving or adding a policy changes which action applies to the overlapping traffic. Decide the intended action first."),
    "FGT-015": ("Delete the redundant policy.", lambda f: ["config firewall policy", " delete <LATER-POLICY-ID>", "end"], False,
                "Confirm its hit count is zero and that NAT, profiles and logging on the earlier policy are what you want."),
    "FGT-016": ("Restrict the source addresses.", lambda f: ["config firewall policy", " edit <POLICY-ID>", '  set srcaddr "<ALLOWED-SOURCES>"', " next", "end"], True,
                "Use the policy's traffic log to find the sources that really need it."),
}


def advice(finding: Finding) -> dict:
    tpl = TEMPLATES.get(finding.rule_id)
    if not tpl:
        from .packs import rule_for
        from .packs.base import fix_commands
        _, rule = rule_for(finding.rule_id)
        return fix_commands(rule, finding) if rule else {}
    summary, build, lockout, caution = tpl
    return {"summary": summary, "commands": build(finding), "validated": False, "validated_on": [],
            "lockout_risk": lockout, "caution": caution}


def script(device_name: str, vendor: str, findings: list[Finding], generated: str, version: str) -> str:
    """Per-device script. Lock-out risks are commented out and placed last."""
    from .packs import pack_for
    pack = pack_for(vendor)
    comment = pack.comment if pack else "#" if vendor == FORTIGATE else "!"
    head = [f"{comment} NetAudit Pro {version} remediation script for {device_name}",
            f"{comment} Generated {generated}. NOT validated on a device: review every line before use.",
            f"{comment} Replace <PLACEHOLDERS>. Lines starting with '{comment} REVIEW' can lock you out and are disabled.",
            f"{comment} Apply in a change window with console access available.", ""]
    safe, risky, seen = [], [], set()
    for f in findings:
        a = f.remediation or advice(f)
        if not a or not a.get("commands"):
            continue
        key = (f.rule_id, tuple(a["commands"]))
        if key in seen:
            continue
        seen.add(key)
        block = [f"{comment} {f.rule_id}: {a['summary']}"]
        if a.get("caution"):
            block.append(f"{comment}   Caution: {a['caution']}")
        if a.get("lockout_risk"):
            block += [f"{comment} REVIEW {c}" for c in a["commands"]]
            risky += block + [""]
        else:
            block += a["commands"]
            safe += block + [""]
    if pack and safe:
        safe = [*pack.script_open, *safe, *pack.script_close]
    elif vendor != FORTIGATE and safe:
        safe = ["configure terminal", *safe, "end"]
    return "\n".join(head + safe + risky) + "\n"
