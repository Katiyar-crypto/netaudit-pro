"""Cisco IOS / IOS XE hardening checks added in v2.4 after the Nipper comparison (docs/NIPPER-COMPARISON.md).

CISCO-085 configuration change logging, CISCO-086 TCP keepalives, CISCO-087 well-known default passwords.
Passwords are decoded only to compare them with the default list: no finding, evidence or log line ever contains one.
"""
from __future__ import annotations

import re

from .models import Finding
from .parser import ParsedConfig

# Well-known factory, lab and trivial passwords. Matching is case-sensitive except where noted in the list itself.
DEFAULTS = {"cisco", "Cisco", "CISCO", "cisco123", "Cisco123", "cisco1", "admin", "Admin", "password", "Password", "Password1", "pass",
            "changeme", "default", "router", "switch", "secret", "enable", "lab", "test", "1234", "12345", "123456", "12345678",
            "letmein", "P@ssw0rd", "Passw0rd", "sanfran", "c", "cisco!", "Cisco!", "admin123", "root", "toor"}

_XLAT = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"


def decode_type7(enc: str) -> str | None:
    """Reverse Cisco type 7 encoding (a fixed XOR, not encryption). None if the string is not valid type 7."""
    try:
        seed = int(enc[:2])
        out = []
        for i in range(2, len(enc) - 1, 2):
            out.append(chr(int(enc[i:i + 2], 16) ^ ord(_XLAT[(seed + i // 2 - 1) % len(_XLAT)])))
        return "".join(out)
    except (ValueError, IndexError):
        return None


_PW_LINE = re.compile(r"^\s*(?P<what>enable\s+password|username\s+(?P<user>\S+)(?:\s+privilege\s+\d+)?\s+password|password)"
                      r"\s+(?:(?P<type>[07])\s+)?(?P<value>\S+)\s*$", re.I)


def _f(rule_id, title, severity, category, description, impact, recommendation, evidence, section=""):
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category, description=description, impact=impact,
                   recommendation=recommendation, evidence=[str(x) for x in evidence[:12]], section=section)


def default_passwords(cfg: ParsedConfig) -> list[tuple[str, int]]:
    """(description without the password, line number) for every type 0 or type 7 password on the default list."""
    out = []
    context = "global"
    for n, raw in enumerate(cfg.raw.replace("\r\n", "\n").split("\n"), 1):
        # Block headers, matched by keyword: some exports (Cisco CML among them) are not indented.
        if re.match(r"^\s*(line|interface|router|aaa\s+group|ip\s+http|snmp-server\s+user)\s", raw, re.I) and not re.search(r"password|secret|key", raw, re.I):
            context = raw.strip()
        m = _PW_LINE.match(raw)
        if not m:
            continue
        kind = (m.group("type") or "0")
        value = m.group("value")
        if kind == "7":
            value = decode_type7(value)
        if value is None or value not in DEFAULTS:
            continue
        what = m.group("what").split()[0].lower()
        if what == "enable":
            label = "enable password"
        elif what == "username":
            label = f"user '{m.group('user')}'"
        else:
            label = f"password under '{context}'"
        out.append((f"{label} (type {kind}) is a well-known default or trivial password (line {n})", n))
    return out


def audit_cisco_hardening(cfg: ParsedConfig) -> list[Finding]:
    raw = cfg.raw
    out: list[Finding] = []
    has = lambda rx: re.search(rx, raw, re.I | re.M) is not None  # noqa: E731

    if not (has(r"^archive\s*$") and has(r"^\s+log\s+config\s*$") and has(r"^\s+logging\s+enable\s*$")):
        out.append(_f("CISCO-085", "Configuration change logging not enabled", "Medium", "Logging and Monitoring",
            "The configuration has no 'archive / log config / logging enable' block, so configuration commands are not logged.",
            "Changes cannot be attributed to an administrator or reconstructed after an incident.",
            "Enable the configuration change logger and send its entries to syslog.",
            ["archive / log config / logging enable: not configured"]))

    missing = [d for d in ("in", "out") if not has(rf"^service\s+tcp-keepalives-{d}\s*$")]
    if missing:
        out.append(_f("CISCO-086", "TCP keepalives not enabled for management sessions", "Low", "Management Access",
            f"'service tcp-keepalives-{'/'.join(missing)}' is not configured.",
            "Orphaned management sessions (for example after a dropped client) stay open and keep consuming VTY lines.",
            "Enable inbound and outbound TCP keepalives.",
            [f"service tcp-keepalives-{d}: not configured" for d in missing]))

    hits = default_passwords(cfg)
    if hits:
        out.append(_f("CISCO-087", "Well-known default or trivial password configured", "Critical", "Authentication",
            f"{len(hits)} password(s) stored as clear text or reversible type 7 match a list of well-known defaults "
            "(for example the vendor's documentation and lab defaults). The value itself is never shown.",
            "Anyone who tries the common defaults gains the matching access, up to full administrative control.",
            "Replace each password with a strong, unique secret stored with 'secret' (type 8 or 9), and remove unused accounts.",
            [h[0] for h in hits]))
    return out
