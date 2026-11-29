"""Vendor pack framework.

A vendor pack is one module per platform. It declares the platform's checks as data (`Rule`), and each check is a
small function over a `Ctx` that returns the offending configuration lines (empty list = no failure found). The
engine (assessment, coverage, remediation, reports) reads everything else from the pack, so adding a platform does
not touch the Cisco IOS or FortiGate code paths.

Every finding carries the 1-based line number of each evidence line in the uploaded file, including for Junos and
PAN-OS configurations, which are normalised to one statement per line ("set ..." form) with the source line kept.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

from ..models import Finding
from ..redaction import redact_line

Hit = tuple[str, int | None]            # (evidence text, 1-based source line or None for derived text)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    category: str
    control: str                         # coverage control ID shown in "What was checked"
    description: str                     # "{n}" is replaced by the number of hits
    impact: str
    recommendation: str
    check: Callable[["Ctx"], list[Hit]]
    applies: str | None = None           # regex over the raw file; no match -> Not applicable
    implementation: str = "implemented"  # or "partial": absence of a hit is not a pass
    fix: tuple | None = None             # (summary, commands | callable(hits)->commands, lockout_risk, caution)
    section: str = ""
    max_evidence: int = 12


@dataclass
class Pack:
    vendor: str                          # parser vendor constant
    family: str                          # rule-family name used by the assessment runner
    prefix: str                          # rule ID prefix, e.g. "ASA"
    os_name: str
    rules: list[Rule]
    context: Callable[[str], "Ctx"]
    facts: Callable[[str], dict]
    document: Callable[["Ctx"], dict] | None = None
    comment: str = "!"                   # remediation script comment marker
    script_open: list[str] = field(default_factory=lambda: ["configure terminal"])
    script_close: list[str] = field(default_factory=lambda: ["end"])
    collection: str = ""                 # how to collect the configuration (shown in docs and errors)


# --------------------------------------------------------------------------- context
class Ctx:
    """Configuration view used by checks. `stmts` are (statement, source line) pairs."""

    def __init__(self, raw: str, stmts: list[Hit] | None = None):
        self.raw = raw.replace("\r\n", "\n").replace("\r", "\n")
        self.src = self.raw.split("\n")
        self.stmts: list[Hit] = stmts if stmts is not None else [(l.rstrip(), i + 1) for i, l in enumerate(self.src)]

    # Line-oriented helpers --------------------------------------------------
    def find(self, pattern: str, flags: int = re.I) -> list[Hit]:
        rx = re.compile(pattern, flags)
        return [(t.strip(), n) for t, n in self.stmts if rx.search(t)]

    def first(self, pattern: str) -> re.Match | None:
        rx = re.compile(pattern, re.I)
        for t, _ in self.stmts:
            m = rx.search(t)
            if m:
                return m
        return None

    def has(self, pattern: str) -> bool:
        return bool(self.find(pattern))

    def values(self, pattern: str, group: int = 1) -> list[str]:
        rx = re.compile(pattern, re.I)
        return [m.group(group) for t, _ in self.stmts for m in [rx.search(t)] if m]

    # Indented block helpers (Cisco-like syntax) ------------------------------
    def blocks(self, header: str) -> list[tuple[Hit, list[Hit]]]:
        """Top-level sections whose header matches; children are the indented lines that follow."""
        rx = re.compile(header, re.I)
        out, cur = [], None
        for t, n in self.stmts:
            if t and not t[0].isspace():
                cur = None
                if rx.search(t.strip()):
                    cur = ((t.strip(), n), [])
                    out.append(cur)
            elif cur is not None and t.strip() and t.strip() != "!":
                cur[1].append((t.strip(), n))
        return out


def child(children: list[Hit], pattern: str) -> Hit | None:
    rx = re.compile(pattern, re.I)
    return next((c for c in children if rx.search(c[0])), None)


# --------------------------------------------------------------------------- Junos: hierarchical -> set statements
_JUNOS_LIST = re.compile(r"^(.*?)\[\s*(.*?)\s*\]\s*(.*)$")


def _junos_tokens_strip(line: str) -> str:
    s = line.strip()
    if s.startswith("#") or s.startswith("/*") or s.startswith("*") or s.startswith("//"):
        return ""
    s = re.sub(r"\s+##.*$", "", s)                      # "## SECRET-DATA" annotations
    s = re.sub(r"/\*.*?\*/", "", s).strip()
    return s


def junos_statements(raw: str) -> list[Hit]:
    """Junos configuration (hierarchical or 'display set') as set statements with source lines.

    Inactive statements are dropped (they are not in effect); 'deactivate' lines remove matching statements.
    """
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    nonblank = [l for l in lines if l.strip() and not l.strip().startswith("#")]
    if nonblank and sum(1 for l in nonblank if l.strip().startswith(("set ", "deactivate "))) >= max(1, len(nonblank) // 2):
        out: list[Hit] = []
        inactive: list[str] = []
        for i, l in enumerate(lines):
            s = l.strip()
            if s.startswith("set "):
                out.append((s, i + 1))
            elif s.startswith("deactivate "):
                inactive.append("set " + s[len("deactivate "):])
        return [(t, n) for t, n in out if not any(t == p or t.startswith(p + " ") for p in inactive)]
    out, stack = [], []                                 # stack of (token, inactive)
    for i, l in enumerate(lines):
        s = _junos_tokens_strip(l)
        if not s:
            continue
        if s == "}":
            if stack:
                stack.pop()
            continue
        inactive = False
        for marker in ("inactive:", "protect:", "replace:"):
            if s.startswith(marker):
                inactive = inactive or marker == "inactive:"
                s = s[len(marker):].strip()
        parent_inactive = any(x[1] for x in stack)
        if s.endswith("{"):
            stack.append((s[:-1].strip(), inactive or parent_inactive))
            continue
        if not s.endswith(";"):
            continue
        s = s[:-1].strip()
        if inactive or parent_inactive:
            continue
        path = " ".join(x[0] for x in stack)
        m = _JUNOS_LIST.match(s)
        items = [f"{m.group(1).strip()} {x} {m.group(3).strip()}".strip() for x in m.group(2).split()] if m else [s]
        for item in items:
            out.append((f"set {path} {item}".replace("  ", " ").strip(), i + 1))
    return out


# --------------------------------------------------------------------------- PAN-OS: XML -> set statements
def panos_statements(raw: str) -> list[Hit]:
    """PAN-OS running-config.xml (or 'set' CLI output) as set statements with source lines."""
    text = raw.lstrip("﻿")
    if re.search(r"^(config|deviceconfig)\s*\{\s*$", text, re.M):
        return _panos_brace(text)
    if not text.lstrip().startswith("<"):
        return [(l.strip(), i + 1) for i, l in enumerate(text.split("\n")) if l.strip().startswith("set ")]
    import xml.etree.ElementTree as ET
    from defusedxml.ElementTree import DefusedXMLParser

    lines: dict[int, int] = {}

    class Builder(ET.TreeBuilder):
        def start(self, tag, attrs):
            el = super().start(tag, attrs)
            lines[id(el)] = parser.parser.CurrentLineNumber
            return el

    parser = DefusedXMLParser(target=Builder(), forbid_dtd=True, forbid_entities=True, forbid_external=True)
    parser.feed(text)
    root = parser.close()
    out: list[Hit] = []

    def token(v: str) -> str:
        v = (v or "").strip()
        return f'"{v}"' if (not v or re.search(r"\s", v)) else v

    def walk(el, path: list[str]):
        kids = list(el)
        if el.tag == "entry" and "name" in el.attrib:
            here = path + [token(el.attrib["name"])]
        elif el.tag == "member":
            out.append(("set " + " ".join(path + [token(el.text or "")]), lines.get(id(el))))
            return
        else:
            here = path + [el.tag]
        if not kids:
            if el.text and el.text.strip():
                out.append(("set " + " ".join(here + [token(el.text)]), lines.get(id(el))))
            else:                                   # empty element: an entry, or a choice such as <none/>
                out.append(("set " + " ".join(here), lines.get(id(el))))
            return
        if el.tag == "entry" and "name" in el.attrib:     # the entry line itself, so evidence points at <entry name=...>
            out.append(("set " + " ".join(here), lines.get(id(el))))
        for k in kids:
            walk(k, here)

    # config/devices/entry[localhost.localdomain]/... -> "set ..."; config/shared and config/mgt-config keep their names.
    for top in root:
        if top.tag == "devices":
            for dev in top:
                for k in dev:
                    walk(k, [])
        else:
            walk(top, [])
    return out


def _panos_brace(text: str) -> list[Hit]:
    """'show config running' brace format: same shape as Junos, mapped to the XML converter's paths."""
    blank = "\n".join("" if l.lstrip().startswith(("!", "#")) or l.strip().startswith("show config") else l for l in text.split("\n"))
    wrapped = re.search(r"^config\s*\{\s*$", blank, re.M) is not None
    out: list[Hit] = []
    for stmt, n in junos_statements(blank):
        body = stmt[4:] if stmt.startswith("set ") else stmt
        if not wrapped:                      # 'deviceconfig { ... }' at top level: already device-relative
            out.append(("set " + body, n))
            continue
        m = re.match(r"config devices \S+ (.*)$", body)
        if m:
            body = m.group(1)
        elif body.startswith("config "):
            body = body[7:]
        else:
            continue
        out.append(("set " + body, n))
    return out


def panos_rules(ctx: "Ctx") -> dict[str, dict]:
    """Security rules: {name: {field: [values], '_line': first line, '_prefix': vsys path}}."""
    rules: dict[str, dict] = {}
    rx = re.compile(r"^set (?:(vsys \S+|shared|device-group \S+) )?(?:(?:pre-|post-)?rulebase )security rules (\"[^\"]+\"|\S+)(?: (.*))?$", re.I)
    for t, n in ctx.stmts:
        m = rx.match(t)
        if not m:
            continue
        name = m.group(2).strip('"')
        r = rules.setdefault(name, {"_line": n, "_prefix": m.group(1) or ""})
        text = m.group(3) or ""
        pairs = _rule_fields(text)
        if len(pairs) > 1:                       # typed form: several fields on one 'set' line
            for key, items in pairs:
                r.setdefault(key, []).extend(items)
            continue
        rest = text.split(None, 1)
        if rest:
            value = rest[1].strip() if len(rest) > 1 else ""
            items = value.strip("[] ").split() if value.startswith("[") else [value]
            r.setdefault(rest[0], []).extend(v.strip('"') for v in items)
    return rules


_RULE_FIELDS = {"from", "to", "source", "destination", "source-user", "category", "application", "service", "action", "disabled",
                "negate-source", "negate-destination", "log-start", "log-end", "log-setting", "description", "tag", "schedule",
                "source-hip", "destination-hip", "rule-type", "group-tag", "source-imei", "source-imsi", "source-nw-slice"}


def _rule_fields(text: str) -> list[tuple[str, list[str]]]:
    """'from untrust to dmz source [ a b ] action allow' -> [(from, [untrust]), (to, [dmz]), ...]; [] if not that form."""
    toks = re.findall(r'"[^"]*"|\[|\]|[^\s\[\]]+', text)
    out: list[tuple[str, list[str]]] = []
    depth = 0
    for tok in toks:
        if tok == "[":
            depth += 1
            continue
        if tok == "]":
            depth -= 1
            continue
        if depth == 0 and tok in _RULE_FIELDS and (not out or out[-1][1]):
            out.append((tok, []))
        elif out:
            out[-1][1].append(tok.strip('"'))
        else:
            return []
    return out if all(v for _, v in out) else []


# --------------------------------------------------------------------------- running a pack
def run_pack(pack: Pack, raw: str, ctx: Ctx | None = None) -> tuple[list[Finding], dict[str, str]]:
    """Return findings and per-rule error references. One failing rule never stops the others."""
    import hashlib
    ctx = ctx or pack.context(raw)
    findings, errors = [], {}
    for rule in pack.rules:
        if rule.applies and not re.search(rule.applies, ctx.raw, re.I | re.M):
            continue                                    # feature not configured: Not applicable, never a finding
        try:
            hits = rule.check(ctx) or []
        except Exception as exc:  # noqa: BLE001 - becomes an ERROR outcome, never a pass
            errors[rule.id] = f"{type(exc).__name__} (reference {hashlib.sha256(f'{rule.id}{exc!r}'.encode()).hexdigest()[:8]})"
            continue
        if not hits:
            continue
        hits = list(dict.fromkeys(hits))
        shown = hits[: rule.max_evidence]
        extra = len(hits) - len(shown)
        evidence = [redact_line(t) for t, _ in shown] + ([f"... and {extra} more"] if extra > 0 else [])
        lines = [n for _, n in shown] + ([None] if extra > 0 else [])
        findings.append(Finding(rule_id=rule.id, title=rule.title, severity=rule.severity, category=rule.category,
                                description=rule.description.replace("{n}", str(len(hits))), impact=rule.impact,
                                recommendation=rule.recommendation, evidence=evidence, evidence_lines=lines,
                                section=rule.section))
    return findings, errors


def fix_commands(rule: Rule, finding: Finding) -> dict:
    if not rule.fix:
        return {}
    summary, cmds, lockout, caution = rule.fix
    commands = cmds(finding) if callable(cmds) else list(cmds)
    return {"summary": summary, "commands": commands, "validated": False, "validated_on": [],
            "lockout_risk": lockout, "caution": caution}


def names_from(finding: Finding, pattern: str) -> list[str]:
    """Pull names (interfaces, ACLs, users) out of a finding's evidence for remediation commands."""
    out = []
    rx = re.compile(pattern, re.I)
    for e in finding.evidence:
        m = rx.search(e)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def iter_unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(v for v in values if v))
