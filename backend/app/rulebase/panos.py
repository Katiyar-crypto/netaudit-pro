"""Palo Alto PAN-OS: security rules, address and service objects and groups (XML, set and brace exports)."""
from __future__ import annotations

import re

from ..packs.base import Ctx, panos_rules, panos_statements
from .model import PROTO_NUM, TCP, AddrSet, FwRule, RuleBase, SvcSet, Tokens, parse_ip

_PFX = r"^set (?:(?:vsys \S+|shared|device-group \S+) )?"
_NAME = r"(\"[^\"]+\"|\S+)"
PREDEFINED = {"service-http": SvcSet.of([(TCP, 80, 80), (TCP, 8080, 8080)]), "service-https": SvcSet.of([(TCP, 443, 443)])}
DENY = {"deny", "drop", "reset-client", "reset-server", "reset-both"}


def _items(value: str) -> list[str]:
    v = value.strip()
    return [x.strip('"') for x in v.strip("[] ").split()] if v.startswith("[") else [v.strip('"')]


def _ports(spec: str) -> list[tuple[int, int]]:
    out = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.append((int(a), int(b)))
        elif part.isdigit():
            out.append((int(part), int(part)))
    return out


def tag_filter_matches(expr: str, tags: set[str]) -> bool | None:
    """Evaluate a dynamic address-group filter ("'tagA' and (tag1 or tag2)") against a tag set; None if unparseable."""
    toks = re.findall(r"'[^']*'|\"[^\"]*\"|\(|\)|[^\s()]+", expr)
    pos = 0

    def atom():
        nonlocal pos
        if pos >= len(toks):
            raise ValueError
        t = toks[pos]
        pos += 1
        if t == "(":
            v = disj()
            if pos >= len(toks) or toks[pos] != ")":
                raise ValueError
            pos += 1
            return v
        if t.lower() in ("and", "or", ")"):
            raise ValueError
        return t.strip("'\"") in tags

    def conj():
        nonlocal pos
        v = atom()
        while pos < len(toks) and toks[pos].lower() == "and":
            pos += 1
            v = atom() and v
        return v

    def disj():
        nonlocal pos
        v = conj()
        while pos < len(toks) and toks[pos].lower() == "or":
            pos += 1
            v = conj() or v
        return v

    try:
        result = disj()
        return result if pos == len(toks) else None
    except ValueError:
        return None


class Objects:
    def __init__(self, stmts):
        self.addr_def: dict[str, AddrSet] = {}
        self.addr_tags: dict[str, set[str]] = {}
        self.dyn_filter: dict[str, str] = {}
        self.addr_groups: dict[str, list[str]] = {}
        self.svc_def: dict[str, SvcSet] = {}
        self.svc_groups: dict[str, list[str]] = {}
        self.defined: dict[str, tuple[str, int]] = {}     # name -> (kind, first line)
        svc_parts: dict[str, dict] = {}
        for t, n in stmts:
            m = re.match(_PFX + r"address " + _NAME + r" (ip-netmask|ip-range|fqdn|ip-wildcard) (\S+)", t)
            if m:
                name = m.group(1).strip('"')
                self.defined.setdefault(name, ("address", n))
                r = parse_ip(m.group(3)) if m.group(2) in ("ip-netmask", "ip-range") else None
                self.addr_def[name] = AddrSet.of([r] if r else [], [] if r else [f"{m.group(2)}:{m.group(3)}"])
                continue
            m = re.match(_PFX + r"address " + _NAME + r" tag (.+)$", t)
            if m:
                self.addr_tags.setdefault(m.group(1).strip('"'), set()).update(_items(m.group(2)))
                continue
            m = re.match(_PFX + r"address-group " + _NAME + r" (static|dynamic)(?: (.*))?$", t)
            if m:
                name = m.group(1).strip('"')
                self.defined.setdefault(name, ("address-group", n))
                if m.group(2) == "static" and m.group(3):
                    self.addr_groups.setdefault(name, []).extend(_items(m.group(3)))
                elif m.group(2) == "dynamic":
                    f = re.match(r"filter (.+)$", m.group(3) or "")
                    if f:
                        self.dyn_filter[name] = f.group(1).strip().strip('"')
                    self.addr_groups.setdefault(name, []).append(f"dynamic-group:{name}")
                continue
            m = re.match(_PFX + r"service " + _NAME + r" protocol (tcp|udp|sctp) (port|source-port|override) ?(.*)$", t)
            if m:
                name = m.group(1).strip('"')
                self.defined.setdefault(name, ("service", n))
                d = svc_parts.setdefault(name, {"proto": m.group(2), "port": []})
                if m.group(3) == "port":
                    d["port"] += _ports(m.group(4))
                continue
            m = re.match(_PFX + r"service-group " + _NAME + r" members (.*)$", t)
            if m:
                name = m.group(1).strip('"')
                self.defined.setdefault(name, ("service-group", n))
                self.svc_groups.setdefault(name, []).extend(_items(m.group(2)))
        for name, d in svc_parts.items():
            p = PROTO_NUM[d["proto"]]
            self.svc_def[name] = SvcSet.of([(p, lo, hi) for lo, hi in (d["port"] or [(0, 65535)])])
        # Dynamic groups: configured addresses whose tags match the filter. IPs registered at run time (User-ID, VM
        # information sources) are not in the file, so the group also keeps a token and never counts as fully known.
        self.dyn_members: dict[str, list[str]] = {}
        for g, expr in self.dyn_filter.items():
            self.dyn_members[g] = [a for a, tags in self.addr_tags.items() if tag_filter_matches(expr, tags)]
            if tag_filter_matches(expr, set()) is None:      # unparseable filter: membership unknown
                self.dyn_members[g] = []
            self.addr_groups[g] = self.dyn_members[g] + [f"dynamic-group:{g}"]

    def addr(self, value: str, seen=None) -> AddrSet:
        v = value.strip('"')
        if v.lower() == "any":
            return AddrSet(any=True)
        if v in self.addr_def:
            return self.addr_def[v]
        if v in self.addr_groups:
            seen = seen or set()
            if v in seen:
                return AddrSet.of([], [v])
            seen.add(v)
            acc = AddrSet.of()
            for m in self.addr_groups[v]:
                acc = acc.union(self.addr(m, seen))
            return acc
        r = parse_ip(v)
        return AddrSet.of([r]) if r else AddrSet.of([], [v])

    def svc(self, value: str, seen=None) -> SvcSet:
        v = value.strip('"')
        if v.lower() == "any":
            return SvcSet(any=True)
        if v in PREDEFINED:
            return PREDEFINED[v]
        if v in self.svc_def:
            return self.svc_def[v]
        if v in self.svc_groups:
            seen = seen or set()
            if v in seen:
                return SvcSet.of([], [v])
            seen.add(v)
            acc = SvcSet.of()
            for m in self.svc_groups[v]:
                acc = acc.union(self.svc(m, seen))
            return acc
        return SvcSet.of([], [v])                      # application-default and unknown names


def _union(values, fn, empty):
    acc = empty
    for v in values:
        acc = acc.union(fn(v))
    return acc


def build(raw: str) -> list[RuleBase]:
    stmts = panos_statements(raw)
    ctx = Ctx(raw, stmts)
    objs = Objects(stmts)
    bases: dict[str, list[FwRule]] = {}
    for name, f in panos_rules(ctx).items():
        g = lambda k, d=("any",): f.get(k) or list(d)  # noqa: E731
        why = ""
        if "yes" in g("negate-source", ["no"]) or "yes" in g("negate-destination", ["no"]):
            why = "negated address match"
        extra = {"users": Tokens.of(g("source-user")), "category": Tokens.of(g("category")),
                 "hip": Tokens.of(g("source-hip") + g("destination-hip"))}
        if f.get("schedule"):
            extra["schedule"] = Tokens.of(g("schedule"), wildcards=())
        action = "deny" if (g("action", ["allow"])[0].lower() in DENY) else "allow"
        rule = FwRule(label=f"rule '{name}'", line=f.get("_line"), action=action,
                      src=_union(g("source"), objs.addr, AddrSet.of()), dst=_union(g("destination"), objs.addr, AddrSet.of()),
                      svc=_union(g("service"), objs.svc, SvcSet.of()), zones_from=Tokens.of(g("from")), zones_to=Tokens.of(g("to")),
                      apps=Tokens.of(g("application")), extra=extra, enabled="yes" not in g("disabled", ["no"]),
                      logged="no" not in g("log-end", ["yes"]), unmodelled=why, raw=name)
        bases.setdefault(f.get("_prefix") or "security rules", []).append(rule)
    return [RuleBase(f"{(k + ' ') if k != 'security rules' else ''}security rules".strip(), v) for k, v in bases.items()]


def unused_objects(raw: str) -> list[tuple[str, int]]:
    stmts = panos_statements(raw)
    objs = Objects(stmts)
    defs = re.compile(_PFX + r"(?:address|address-group|service|service-group) " + _NAME)
    used: set[str] = set()
    for t, _ in stmts:
        m = defs.match(t)
        body = t[m.end():] if m else t
        used.update(x.strip('"[]') for x in body.split())
    for members in objs.dyn_members.values():
        used.update(members)
    return [(f"{kind} {name}", n) for name, (kind, n) in objs.defined.items() if name not in used]
