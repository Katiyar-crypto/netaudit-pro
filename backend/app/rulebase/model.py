"""Vendor-neutral firewall rule-base model and analysis.

Each vendor builder (asa.py, panos.py, fortios.py) turns its configuration into an ordered list of `FwRule` per
rule base (an ASA access list, a PAN-OS vsys rulebase, a FortiOS VDOM policy table). Addresses and services are
resolved to numeric ranges through the device's own objects and groups, so coverage is decided on what a rule
matches, not on object names: an earlier rule for 10.0.0.0/8 covers a later one for 10.1.1.0/24.

Anything that cannot be resolved (FQDN objects, regions, dynamic lists, unknown names) is kept as a named token.
A token is covered only by "any" or by the same token, so unresolved data can hide a finding but never invent one.
Rules with matching conditions the model does not represent (negation, identity, schedules other than always,
internet-service databases) are marked unmodelled and never take part in coverage.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

# ----------------------------------------------------------------------------- address sets
V4_MAX, V6_MAX = (1 << 32) - 1, (1 << 128) - 1


def _merge(ranges):
    out = []
    for ver, lo, hi in sorted(ranges):
        if out and out[-1][0] == ver and lo <= out[-1][2] + 1:
            if hi > out[-1][2]:
                out[-1] = (ver, out[-1][1], hi)
        else:
            out.append((ver, lo, hi))
    return tuple(out)


@dataclass(frozen=True)
class AddrSet:
    """`any` = every address; otherwise merged (version, low, high) ranges plus unresolved tokens."""
    any: bool = False
    ranges: tuple = ()
    tokens: frozenset = frozenset()

    @staticmethod
    def of(ranges=(), tokens=(), any_=False) -> "AddrSet":
        if any_:
            return AddrSet(any=True)
        merged = _merge(ranges)
        full = {(4, 0, V4_MAX), (6, 0, V6_MAX)}
        if not tokens and merged and set(merged) >= full:
            return AddrSet(any=True)
        return AddrSet(False, merged, frozenset(tokens))

    def union(self, other: "AddrSet") -> "AddrSet":
        if self.any or other.any:
            return AddrSet(any=True)
        return AddrSet.of(self.ranges + other.ranges, self.tokens | other.tokens)

    def covers(self, other: "AddrSet") -> bool:
        if self.any:
            return True
        if other.any:
            return False
        if not other.tokens <= self.tokens:
            return False
        return all(any(v == ov and lo <= olo and ohi <= hi for v, lo, hi in self.ranges) for ov, olo, ohi in other.ranges)

    def is_everything_v4(self) -> bool:
        return self.any or (4, 0, V4_MAX) in self.ranges

    def intersects(self, other: "AddrSet") -> bool | None:
        """True or False when decidable from resolved ranges; None when unresolved names make it unknown."""
        if self.empty or other.empty:
            return False
        if self.any or other.any:
            return True
        if any(v == ov and lo <= ohi and olo <= hi for v, lo, hi in self.ranges for ov, olo, ohi in other.ranges):
            return True
        return None if (self.tokens or other.tokens) else False

    @property
    def empty(self) -> bool:
        return not self.any and not self.ranges and not self.tokens

    def describe(self, limit: int = 3) -> str:
        if self.any:
            return "any"
        parts = [_fmt_range(r) for r in self.ranges[:limit]] + sorted(self.tokens)[:limit]
        more = len(self.ranges) + len(self.tokens) - len(parts)
        return ", ".join(parts) + (f" +{more}" if more > 0 else "")


def _fmt_range(r) -> str:
    ver, lo, hi = r
    cls = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    nets = list(ipaddress.summarize_address_range(cls(lo), cls(hi)))
    if len(nets) == 1:
        n = nets[0]
        return str(n.network_address) if n.num_addresses == 1 else str(n)
    return f"{cls(lo)}-{cls(hi)}"


def parse_ip(text: str):
    """'10.0.0.0/8', '10.0.0.1', '10.0.0.0 255.0.0.0', '10.0.0.1-10.0.0.9', IPv6 forms -> (ver, lo, hi) or None."""
    t = text.strip().strip('"')
    try:
        if " " in t:
            a, m = t.split(None, 1)
            n = ipaddress.ip_network(f"{a}/{m.strip()}", strict=False)
            return (n.version, int(n.network_address), int(n.broadcast_address))
        if "-" in t and t.count("-") == 1 and "/" not in t:
            a, b = (ipaddress.ip_address(x.strip()) for x in t.split("-"))
            return (a.version, int(a), int(b)) if a.version == b.version and int(a) <= int(b) else None
        n = ipaddress.ip_network(t, strict=False)
        return (n.version, int(n.network_address), int(n.broadcast_address))
    except ValueError:
        return None


# ----------------------------------------------------------------------------- service sets
TCP, UDP, ICMP, ICMP6, SCTP = 6, 17, 1, 58, 132
PROTO_NUM = {"tcp": TCP, "udp": UDP, "icmp": ICMP, "icmp6": ICMP6, "ipv6-icmp": ICMP6, "sctp": SCTP, "gre": 47, "esp": 50, "ah": 51,
             "igmp": 2, "ospf": 89, "eigrp": 88, "pim": 103, "ipinip": 4, "ipsec": 50, "pcp": 108, "snp": 109, "nos": 94}
PORTED = {TCP, UDP, SCTP}


@dataclass(frozen=True)
class SvcSet:
    """`any` = every protocol and port; items = (protocol or None for any protocol, low port, high port)."""
    any: bool = False
    items: tuple = ()
    tokens: frozenset = frozenset()

    @staticmethod
    def of(items=(), tokens=(), any_=False) -> "SvcSet":
        if any_ or any(p is None for p, _, _ in items):
            return SvcSet(any=True)
        return SvcSet(False, tuple(sorted(set(items))), frozenset(tokens))

    def union(self, other: "SvcSet") -> "SvcSet":
        if self.any or other.any:
            return SvcSet(any=True)
        return SvcSet.of(self.items + other.items, self.tokens | other.tokens)

    def covers(self, other: "SvcSet") -> bool:
        if self.any:
            return True
        if other.any or not other.tokens <= self.tokens:
            return False
        return all(any(p == op and lo <= olo and ohi <= hi for p, lo, hi in self.items) for op, olo, ohi in other.items)

    def intersects(self, other: "SvcSet") -> bool | None:
        if self.empty or other.empty:
            return False
        if self.any or other.any:
            return True
        if any(p == op and lo <= ohi and olo <= hi for p, lo, hi in self.items for op, olo, ohi in other.items):
            return True
        return None if (self.tokens or other.tokens) else False

    def includes(self, proto: int, port: int) -> bool:
        return self.any or any(p == proto and lo <= port <= hi for p, lo, hi in self.items)

    @property
    def empty(self) -> bool:
        return not self.any and not self.items and not self.tokens

    def describe(self, limit: int = 4) -> str:
        if self.any:
            return "any"
        names = {TCP: "tcp", UDP: "udp", ICMP: "icmp", ICMP6: "icmp6", SCTP: "sctp"}
        parts = []
        for p, lo, hi in self.items[:limit]:
            n = names.get(p, f"proto {p}")
            parts.append(n if p not in PORTED or (lo, hi) == (0, 65535) else f"{n}/{lo}" if lo == hi else f"{n}/{lo}-{hi}")
        parts += sorted(self.tokens)[:limit]
        more = len(self.items) + len(self.tokens) - len(parts)
        return ", ".join(parts) + (f" +{more}" if more > 0 else "")


def ports(proto: int, lo: int = 0, hi: int = 65535) -> tuple:
    return (proto, lo, hi)


def whole(proto: int) -> tuple:
    return (proto, 0, 65535)


# ----------------------------------------------------------------------------- generic token dimension
@dataclass(frozen=True)
class Tokens:
    any: bool = True
    values: frozenset = frozenset()

    @staticmethod
    def of(values, wildcards=("any", "all")) -> "Tokens":
        vals = {v for v in values if v}
        if not vals or vals & set(wildcards):
            return Tokens(True)
        return Tokens(False, frozenset(vals))

    def covers(self, other: "Tokens") -> bool:
        return self.any or (not other.any and other.values <= self.values)

    def intersects(self, other: "Tokens") -> bool:
        return self.any or other.any or bool(self.values & other.values)

    def describe(self) -> str:
        return "any" if self.any else ", ".join(sorted(self.values)[:4]) + (f" +{len(self.values) - 4}" if len(self.values) > 4 else "")


# ----------------------------------------------------------------------------- rules
@dataclass
class FwRule:
    label: str                           # how the report names it: "rule 'web-in'", "policy 12", "OUTSIDE_IN line 4"
    line: int | None
    action: str                          # "allow" or "deny"
    src: AddrSet
    dst: AddrSet
    svc: SvcSet
    zones_from: Tokens = field(default_factory=Tokens)
    zones_to: Tokens = field(default_factory=Tokens)
    apps: Tokens = field(default_factory=Tokens)
    extra: dict = field(default_factory=dict)       # other token dimensions that must also cover (users, schedule...)
    enabled: bool = True
    logged: bool = True
    unmodelled: str = ""                 # reason this rule is left out of coverage analysis
    raw: str = ""

    def covers(self, other: "FwRule") -> bool:
        if not (self.zones_from.covers(other.zones_from) and self.zones_to.covers(other.zones_to) and self.apps.covers(other.apps)):
            return False
        for k in set(self.extra) | set(other.extra):
            if not self.extra.get(k, Tokens()).covers(other.extra.get(k, Tokens())):
                return False
        return self.src.covers(other.src) and self.dst.covers(other.dst) and self.svc.covers(other.svc)

    def covers_tokens(self, other: "FwRule") -> bool:
        """The non-address dimensions (zones, applications, users...) cover the other rule's."""
        if not (self.zones_from.covers(other.zones_from) and self.zones_to.covers(other.zones_to) and self.apps.covers(other.apps)):
            return False
        return all(self.extra.get(k, Tokens()).covers(other.extra.get(k, Tokens())) for k in set(self.extra) | set(other.extra))

    def intersects(self, other: "FwRule") -> bool | None:
        """Some packet matches both rules: True, False, or None when unresolved names make it unknown."""
        if not (self.zones_from.intersects(other.zones_from) and self.zones_to.intersects(other.zones_to) and self.apps.intersects(other.apps)):
            return False
        if not all(self.extra.get(k, Tokens()).intersects(other.extra.get(k, Tokens())) for k in set(self.extra) | set(other.extra)):
            return False
        parts = (self.src.intersects(other.src), self.dst.intersects(other.dst), self.svc.intersects(other.svc))
        if False in parts:
            return False
        return None if None in parts else True

    def describe(self) -> str:
        z = "" if self.zones_from.any and self.zones_to.any else f" {self.zones_from.describe()} -> {self.zones_to.describe()}"
        a = "" if self.apps.any else f" app {self.apps.describe()}"
        return f"{self.action}{z} {self.src.describe()} -> {self.dst.describe()} [{self.svc.describe()}]{a}"


@dataclass
class RuleBase:
    name: str                            # "access-list OUTSIDE_IN", "vsys1 security rules", "VDOM root policies"
    rules: list[FwRule]
    exposed: bool = True                 # rules here filter transit traffic (ASA: bound with access-group)


# ----------------------------------------------------------------------------- analysis
CLEARTEXT = {(TCP, 21): "ftp", (TCP, 23): "telnet", (UDP, 69): "tftp", (TCP, 80): "http", (TCP, 110): "pop3", (TCP, 143): "imap",
             (TCP, 389): "ldap", (TCP, 512): "rexec", (TCP, 513): "rlogin", (TCP, 514): "rsh", (UDP, 161): "snmp", (TCP, 119): "nntp"}
ADMIN = {(TCP, 22): "ssh", (TCP, 23): "telnet", (TCP, 3389): "rdp", (TCP, 5900): "vnc", (TCP, 445): "smb", (TCP, 139): "netbios",
         (TCP, 135): "msrpc", (TCP, 1433): "mssql", (TCP, 3306): "mysql", (TCP, 5432): "postgresql", (TCP, 1521): "oracle",
         (UDP, 161): "snmp", (TCP, 5985): "winrm", (TCP, 5986): "winrm", (TCP, 6379): "redis", (TCP, 9200): "elasticsearch",
         (TCP, 27017): "mongodb", (TCP, 2375): "docker"}
RISKY = {**CLEARTEXT, **ADMIN}
# Application names (PAN-OS App-ID) that are clear-text or remote administration protocols.
RISKY_APPS = {"telnet", "ftp", "tftp", "rsh", "rlogin", "rexec", "snmp", "snmpv1", "snmpv2", "vnc", "ms-rdp", "ssh", "ms-ds-smb", "netbios-ss",
              "msrpc", "mssql-db", "mysql", "postgres", "oracle", "ldap", "pop3", "imap", "winrm", "redis", "mongodb", "elasticsearch"}
LIMIT = 4000


@dataclass
class Coverage:
    later: FwRule
    earlier: FwRule

    @property
    def conflict(self) -> bool:
        return self.later.action != self.earlier.action


_HUGE = 1 << 200
_EMPTY = (_HUGE, -1)


def _addr_hull(a: AddrSet) -> tuple[int, int]:
    """Bounding interval of an address set (IPv6 placed above IPv4). If A covers B, hull(A) contains hull(B)."""
    if a.any:
        return (-1, _HUGE)
    if not a.ranges:
        return _EMPTY
    enc = [(lo + (1 << 40) if v == 6 else lo, hi + (1 << 40) if v == 6 else hi) for v, lo, hi in a.ranges]
    return (min(x for x, _ in enc), max(y for _, y in enc))


def _svc_hull(s: SvcSet) -> tuple[int, int]:
    if s.any:
        return (-1, _HUGE)
    if not s.items:
        return _EMPTY
    return (min(p * 65536 + lo for p, lo, _ in s.items), max(p * 65536 + hi for p, _, hi in s.items))


def coverage(rb: RuleBase) -> list[Coverage]:
    """For each enabled, modelled rule, the first earlier enabled, modelled rule that matches everything it matches.

    Pairs are rejected first on bounding intervals (destination, source, service), which keeps a 4,000-entry rule base
    to a few seconds in plain Python. The result is cached on the rule base."""
    cached = getattr(rb, "_coverage", None)
    if cached is not None:
        return cached
    active = [r for r in rb.rules[:LIMIT] if r.enabled and not r.unmodelled]
    hulls = [_addr_hull(r.dst) + _addr_hull(r.src) + _svc_hull(r.svc) for r in active]
    dims = ("dst", "src", "svc")
    postings: dict[tuple[str, str], set[int]] = {}       # (dimension, unresolved name) -> earlier rules holding it
    wild: dict[str, set[int]] = {d: set() for d in dims}  # dimension -> earlier rules matching any
    out = []
    for i, later in enumerate(active):
        if not (later.src.empty or later.dst.empty or later.svc.empty):
            # Unresolved names must appear in the earlier rule too (or it matches any): narrow the candidates first.
            cand = None
            for d in dims:
                toks = getattr(later, d).tokens
                if toks and not getattr(later, d).any:
                    c = set.intersection(*(postings.get((d, t), set()) for t in toks)) | wild[d]
                    cand = c if cand is None else cand & c
                    if not cand:
                        break
            d0, d1, s0, s1, v0, v1 = hulls[i]
            for j in (sorted(cand) if cand is not None else range(i)):
                e = hulls[j]
                if e[0] <= d0 and e[1] >= d1 and e[2] <= s0 and e[3] >= s1 and e[4] <= v0 and e[5] >= v1 and active[j].covers(later):
                    out.append(Coverage(later, active[j]))
                    break
        for d in dims:
            v = getattr(later, d)
            if v.any:
                wild[d].add(i)
            for t in v.tokens:
                postings.setdefault((d, t), set()).add(i)
    rb._coverage = out
    return out


# ----------------------------------------------------------------------------- anomaly taxonomy
# Al-Shaer and Hamed's classification of rule-pair anomalies (shadowing, correlation, generalization, redundancy),
# extended with shadowing by a combination of earlier rules. See docs/RESEARCH.md.
PAIR_LIMIT = 2500           # pairwise anomaly scan is quadratic; larger rule bases are analysed up to this many rules


@dataclass
class Combination:
    later: FwRule
    earlier: list            # the earlier rules that together match everything `later` matches
    dimension: str           # the dimension (src, dst or svc) split across them

    @property
    def conflict(self) -> bool:
        return any(e.action != self.later.action for e in self.earlier)


@dataclass
class Pair:
    first: FwRule            # earlier in the rule order
    second: FwRule


@dataclass
class Anomalies:
    combination: list        # Combination: later rule fully matched by several earlier rules together
    upward: list             # Pair: `first` is redundant to later, broader `second` (same action, nothing in between differs)
    correlation: list        # Pair: partial overlap with opposite actions; rule order decides the overlap
    generalization: list     # Pair: `second` is broader than `first` with the opposite action (usually an intended exception)
    truncated: bool = False


def _catch_all(r: FwRule) -> bool:
    return r.src.is_everything_v4() and r.dst.is_everything_v4() and r.svc.any and r.zones_from.any and r.zones_to.any and r.apps.any


def _overlap(h1, h2) -> bool:
    return h1[0] <= h2[1] and h2[0] <= h1[1] and h1[2] <= h2[3] and h2[2] <= h1[3] and h1[4] <= h2[5] and h2[4] <= h1[5]


def anomalies(rb: RuleBase) -> Anomalies:
    """Rule-pair anomalies beyond single-rule coverage. Cached on the rule base.

    Only rules whose addresses and services are fully resolved are compared, so an unresolved object name never
    produces a correlation or generalization claim."""
    cached = getattr(rb, "_anomalies", None)
    if cached is not None:
        return cached
    active = [r for r in rb.rules if r.enabled and not r.unmodelled]
    truncated = len(active) > PAIR_LIMIT
    active = active[:PAIR_LIMIT]
    covered = {id(c.later) for c in coverage(rb)}
    hulls = [_addr_hull(r.dst) + _addr_hull(r.src) + _svc_hull(r.svc) for r in active]
    resolved = [not (r.src.tokens or r.dst.tokens or r.svc.tokens) for r in active]
    combo, upward, corr, gen = [], [], [], []
    for i, later in enumerate(active):
        if later.src.empty or later.dst.empty or later.svc.empty:
            continue
        partial = {"src": [], "dst": [], "svc": []}     # earlier rules covering `later` in every dimension but one
        for j in range(i):
            if not _overlap(hulls[i], hulls[j]):
                continue
            e = active[j]
            if id(later) not in covered and e.covers_tokens(later):
                cov = {d: getattr(e, d).covers(getattr(later, d)) for d in ("src", "dst", "svc")}
                miss = [d for d, ok in cov.items() if not ok]
                if len(miss) == 1 and getattr(e, miss[0]).intersects(getattr(later, miss[0])):
                    partial[miss[0]].append(e)
            if not (resolved[i] and resolved[j]) or id(e) in covered or id(later) in covered:
                continue
            if e.covers(later) or not e.intersects(later):
                continue
            if later.covers(e):
                if _catch_all(later):
                    pass         # every rule is inside the final catch-all; explicit entries above it are kept on purpose
                elif later.action != e.action:
                    gen.append(Pair(e, later))
                elif not any(m.action != e.action and m.intersects(e) is not False for m in active[j + 1:i]):
                    upward.append(Pair(e, later))
            elif later.action != e.action and not (_catch_all(later) or _catch_all(e)):
                corr.append(Pair(e, later))      # a catch-all (for example 'any4 any4') overlaps everything by design
        if id(later) in covered:
            continue
        for d, rules in partial.items():
            if len(rules) < 2:
                continue
            union = getattr(rules[0], d)
            for r in rules[1:]:
                union = union.union(getattr(r, d))
            if union.covers(getattr(later, d)):
                combo.append(Combination(later, rules, d))
                break
    # an earlier rule reported redundant to a later one is reported once, against the nearest later rule
    seen, up = set(), []
    for p in upward:
        if id(p.first) not in seen and id(p.first) not in {id(c.later) for c in combo}:
            seen.add(id(p.first))
            up.append(p)
    result = Anomalies(combo, up, corr, gen, truncated)
    rb._anomalies = result
    return result


def _short(r: FwRule) -> str:
    at = f" at line {r.line}" if r.line and f"line {r.line}" not in r.label else ""
    return f"{r.label}{at} ({r.action})"


def evidence_combination(c: Combination) -> tuple[str, int | None]:
    names = ", ".join(_short(e) for e in c.earlier[:5]) + (f" and {len(c.earlier) - 5} more" if len(c.earlier) > 5 else "")
    tag = (f"at least one has the opposite action, so {c.later.action} is never applied" if c.conflict
           else "all have the same action: redundant")
    return (f"{c.later.label} ({c.later.describe()}) is fully covered by earlier rules taken together, split by {c.dimension}: "
            f"{names}; {tag}", c.later.line)


def evidence_upward(p: Pair) -> tuple[str, int | None]:
    return (f"{p.first.label} ({p.first.describe()}) is covered by later {_short(p.second)} with the same action, and no rule "
            f"between them handles this traffic differently; removing it leaves the allow/deny outcome unchanged, but the traffic then "
            f"takes the later rule's logging and inspection settings",
            p.first.line)


def evidence_correlation(p: Pair) -> tuple[str, int | None]:
    return (f"{p.second.label} ({p.second.describe()}) partly overlaps earlier {_short(p.first)} ({p.first.describe()}) with the "
            f"opposite action; for the overlapping traffic the earlier rule's {p.first.action} applies", p.second.line)


def risky_from_any(rb: RuleBase) -> list[tuple[FwRule, list[str]]]:
    """Allow rules from any source that open clear-text or administration services (named ports or applications)."""
    out = []
    for r in rb.rules:
        if not (r.enabled and r.action == "allow" and r.src.is_everything_v4() and not r.unmodelled.startswith("negat")):
            continue
        if r.svc.any and r.apps.any:
            continue                         # any-any style rules have their own check
        names = sorted({n for (p, port), n in RISKY.items() if r.svc.includes(p, port) and not r.svc.any})
        if not r.apps.any:
            names = sorted(set(names) | (r.apps.values & RISKY_APPS))
        if names:
            out.append((r, names))
    return out


def evidence_coverage(c: Coverage) -> tuple[str, int | None]:
    tag = f"opposite action: {c.later.action} is never applied" if c.conflict else "same action: redundant"
    at = f" at line {c.earlier.line}" if c.earlier.line and f"line {c.earlier.line}" not in c.earlier.label else ""
    return (f"{c.later.label} ({c.later.describe()}) is fully covered by earlier {c.earlier.label}{at} ({c.earlier.action}); {tag}",
            c.later.line)
