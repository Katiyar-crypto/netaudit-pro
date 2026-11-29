"""Cisco IOS / IOS XE access-list model and context-aware filter analysis.

Design principles
-----------------
* An ACL is only analysed as a *traffic filter* when it is bound to an
  interface (``ip access-group``). ACLs used as route filters
  (``distribute-list``, ``route-map match ip address``) or that are never
  referenced are not reported as permitting services. Treating a routing
  prefix filter as a packet filter is the most common source of false
  positives in configuration auditors.
* Addresses are modelled as (base, wildcard) pairs, which handles host,
  subnet, ``any`` and non-contiguous wildcards exactly. Set containment
  (A covers B) is computed bitwise, so redundancy and shadowing are proven,
  not guessed.
* Rules that cannot be modelled precisely (unsupported options, time-ranges,
  unresolved object-groups) never "cover" another rule, so analysis errs
  towards missing a redundancy rather than inventing one.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

FULL = 0xFFFFFFFF
ANY_ADDR = ((0, FULL),)

PROTOCOLS = {"ip": None, "ipv4": None, "tcp": 6, "udp": 17, "icmp": 1, "igmp": 2, "ipinip": 4, "gre": 47,
             "esp": 50, "ahp": 51, "eigrp": 88, "ospf": 89, "nos": 94, "pim": 103, "pcp": 108, "sctp": 132}
PROTOCOL_NAMES = {v: k for k, v in PROTOCOLS.items() if v is not None}

PORT_NAMES = {
    "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19, "cmd": 514, "daytime": 13, "discard": 9,
    "dnsix": 195, "domain": 53, "drip": 3949, "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20,
    "gopher": 70, "hostname": 101, "ident": 113, "irc": 194, "isakmp": 500, "klogin": 543, "kshell": 544,
    "login": 513, "lpd": 515, "mobile-ip": 434, "msrpc": 135, "nameserver": 42, "netbios-dgm": 138,
    "netbios-ns": 137, "netbios-ss": 139, "nntp": 119, "non500-isakmp": 4500, "ntp": 123, "onep-plain": 15001,
    "onep-tls": 15002, "pim-auto-rp": 496, "pop2": 109, "pop3": 110, "rip": 520, "smtp": 25, "snmp": 161,
    "snmptrap": 162, "sunrpc": 111, "syslog": 514, "tacacs": 49, "tacacs-ds": 65, "talk": 517, "telnet": 23,
    "tftp": 69, "time": 37, "uucp": 540, "who": 513, "whois": 43, "www": 80, "xdmcp": 177, "ssh": 22,
    "https": 443, "http": 80, "ldap": 389, "ldaps": 636, "kerberos": 88,
}

# (protocol, port) -> label. Protocol None means "tcp or udp".
ADMIN_SERVICES = {(6, 22): "ssh", (6, 23): "telnet", (6, 49): "tacacs", (6, 80): "http", (6, 443): "https",
                  (17, 161): "snmp", (17, 162): "snmptrap", (17, 514): "syslog", (6, 3389): "rdp",
                  (6, 5900): "vnc", (6, 830): "netconf", (6, 8080): "http-alt", (6, 8443): "https-alt"}
CLEARTEXT_SERVICES = {(6, 20): "ftp-data", (6, 21): "ftp", (6, 23): "telnet", (6, 25): "smtp", (6, 49): "tacacs",
                      (17, 69): "tftp", (6, 80): "http", (6, 110): "pop3", (6, 143): "imap", (6, 389): "ldap",
                      (6, 512): "exec", (6, 513): "login", (6, 514): "shell", (6, 873): "rsync", (6, 119): "nntp"}
SENSITIVE_SERVICES = {(6, 135): "msrpc", (17, 137): "netbios-ns", (6, 137): "netbios-ns", (17, 138): "netbios-dgm",
                      (6, 138): "netbios-dgm", (6, 139): "netbios-ssn", (6, 445): "smb", (17, 445): "smb",
                      (6, 1433): "mssql", (17, 1434): "mssql-monitor", (6, 1521): "oracle", (6, 3306): "mysql",
                      (6, 5432): "postgresql", (6, 88): "kerberos", (17, 88): "kerberos", (6, 3268): "ldap-gc",
                      (6, 2049): "nfs", (6, 111): "rpcbind", (17, 1812): "radius"}
UNNECESSARY_SERVICES = {(6, 7): "echo", (17, 7): "echo", (6, 9): "discard", (17, 9): "discard", (6, 13): "daytime",
                        (17, 13): "daytime", (6, 17): "qotd", (17, 17): "qotd", (6, 19): "chargen",
                        (17, 19): "chargen", (6, 79): "finger", (6, 70): "gopher"}

_UNMODELLED_OPTIONS = {"fragments", "time-range", "dscp", "tos", "precedence", "ttl", "option", "reflect",
                       "evaluate", "dynamic", "match-any", "match-all", "packet-length"}


# ======================================================================= value types
def _ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


def _contiguous(wild: int) -> bool:
    return (wild & (wild + 1)) == 0


def _addr_covers(a: tuple, b: tuple) -> bool:
    """(base, wildcard) A matches every address B matches."""
    a_base, a_wild = a
    b_base, b_wild = b
    return (b_wild & ~a_wild & FULL) == 0 and ((a_base ^ b_base) & ~a_wild & FULL) == 0


def _set_covers(a_set, b_set) -> bool:
    return all(any(_addr_covers(a, b) for a in a_set) for b in b_set)


def prefix_len(wild: int) -> int | None:
    return 32 - wild.bit_length() if _contiguous(wild) else None


def fmt_addr(entry: tuple) -> str:
    base, wild = entry
    if wild == FULL:
        return "any"
    if wild == 0:
        return f"host {ipaddress.IPv4Address(base)}"
    p = prefix_len(wild)
    return f"{ipaddress.IPv4Address(base)}/{p}" if p is not None else f"{ipaddress.IPv4Address(base)} {ipaddress.IPv4Address(wild)}"


PortSet = tuple  # tuple of (lo, hi) intervals; None means any port


def _ports_cover(a, b) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    return all(any(lo_a <= lo_b and hi_b <= hi_a for lo_a, hi_a in a) for lo_b, hi_b in b)


def _port(token: str) -> int | None:
    if token.isdigit():
        return int(token)
    return PORT_NAMES.get(token.lower())


@dataclass
class Service:
    proto: int | None          # None = any IP protocol
    sport: PortSet | None = None
    dport: PortSet | None = None
    established: bool = False

    def covers(self, other: "Service") -> bool:
        if self.proto is not None and self.proto != other.proto:
            return False
        if self.proto is None:
            return not self.established
        if self.established and not other.established:
            return False
        return _ports_cover(self.sport, other.sport) and _ports_cover(self.dport, other.dport)


@dataclass
class Ace:
    acl: str
    acl_type: str
    seq: str
    action: str
    raw: str
    src: tuple = ANY_ADDR
    dst: tuple = ANY_ADDR
    services: list = field(default_factory=lambda: [Service(None)])
    log: bool = False
    modelled: bool = True
    noncontiguous: list = field(default_factory=list)
    problems: list = field(default_factory=list)

    @property
    def any_src(self) -> bool:
        return any(w == FULL for _, w in self.src)

    @property
    def any_dst(self) -> bool:
        return any(w == FULL for _, w in self.dst)

    @property
    def any_service(self) -> bool:
        return any(s.proto is None for s in self.services)

    @property
    def is_permit_all(self) -> bool:
        return self.action == "permit" and self.any_src and self.any_dst and self.any_service and self.modelled

    def covers(self, other: "Ace") -> bool:
        if not self.modelled or not other.modelled:
            return False
        return (_set_covers(self.src, other.src) and _set_covers(self.dst, other.dst)
                and all(any(a.covers(b) for a in self.services) for b in other.services))

    def label(self) -> str:
        return f"{self.seq} {self.raw}".strip() if self.seq and not self.raw.startswith(self.seq) else self.raw


# ======================================================================= object groups
def parse_object_groups(blocks: list[dict]) -> tuple[dict, dict]:
    networks: dict[str, list] = {}
    services: dict[str, list] = {}
    pending_nested: dict[str, list[str]] = {}
    for block in blocks:
        m = re.match(r"(?i)^object-group\s+(network|service)\s+(\S+)", block["header"])
        if not m:
            continue
        kind, name = m.group(1).lower(), m.group(2)
        if kind == "network":
            entries = []
            for line in block["lines"]:
                tok = line.split()
                try:
                    if tok[0] == "host":
                        entries.append((_ip(tok[1]), 0))
                    elif tok[0] == "range":
                        for net in ipaddress.summarize_address_range(ipaddress.IPv4Address(tok[1]), ipaddress.IPv4Address(tok[2])):
                            entries.append((int(net.network_address), int(net.hostmask)))
                    elif tok[0] == "group-object":
                        pending_nested.setdefault(name, []).append(tok[1])
                    elif "/" in tok[0]:
                        net = ipaddress.IPv4Network(tok[0], strict=False)
                        entries.append((int(net.network_address), int(net.hostmask)))
                    elif re.match(r"\d+\.\d+\.\d+\.\d+$", tok[0]) and len(tok) > 1:
                        net = ipaddress.IPv4Network(f"{tok[0]}/{tok[1]}", strict=False)
                        entries.append((int(net.network_address), int(net.hostmask)))
                except (ValueError, IndexError):
                    continue
            networks[name] = entries
        else:
            entries = []
            for line in block["lines"]:
                tok = line.split()
                if not tok:
                    continue
                protos = {"tcp": [6], "udp": [17], "tcp-udp": [6, 17], "icmp": [1], "ip": [None]}.get(tok[0].lower())
                if protos is None:
                    if tok[0].isdigit():
                        protos = [int(tok[0])]
                    else:
                        continue
                ports, rest = _parse_port_op(tok[1:])
                for proto in protos:
                    entries.append(Service(proto, None, ports if proto in (6, 17) else None))
            services[name] = entries
    for name, nested in pending_nested.items():
        for child in nested:
            networks.setdefault(name, []).extend(networks.get(child, []))
    return networks, services


def _parse_port_op(tokens: list[str]):
    """Parse a port operator at the head of tokens; returns (PortSet|None, remaining tokens)."""
    if not tokens:
        return None, tokens
    op = tokens[0].lower()
    if op == "eq":
        ports, i = [], 1
        while i < len(tokens) and _port(tokens[i]) is not None:
            p = _port(tokens[i])
            ports.append((p, p))
            i += 1
        return (tuple(ports) if ports else None), tokens[i:]
    if op == "range" and len(tokens) >= 3 and _port(tokens[1]) is not None and _port(tokens[2]) is not None:
        return ((_port(tokens[1]), _port(tokens[2])),), tokens[3:]
    if op == "gt" and len(tokens) >= 2 and _port(tokens[1]) is not None:
        return ((_port(tokens[1]) + 1, 65535),), tokens[2:]
    if op == "lt" and len(tokens) >= 2 and _port(tokens[1]) is not None:
        return ((0, _port(tokens[1]) - 1),), tokens[2:]
    if op == "neq" and len(tokens) >= 2 and _port(tokens[1]) is not None:
        p = _port(tokens[1])
        return tuple(x for x in ((0, p - 1), (p + 1, 65535)) if x[0] <= x[1]), tokens[2:]
    return None, tokens


# ======================================================================= ACE parsing
def _parse_address(tokens: list[str], ace: Ace, groups: dict, standard: bool):
    if not tokens:
        raise ValueError("missing address")
    t = tokens[0].lower()
    if t == "any":
        return ANY_ADDR, tokens[1:]
    if t == "host":
        return ((_ip(tokens[1]), 0),), tokens[2:]
    if t in ("object-group", "addrgroup"):
        members = groups.get(tokens[1])
        if not members:
            ace.modelled = False
            ace.problems.append(f"unresolved object-group {tokens[1]}")
            return ANY_ADDR, tokens[2:]
        return tuple(members), tokens[2:]
    if "/" in t:
        net = ipaddress.IPv4Network(t, strict=False)
        return ((int(net.network_address), int(net.hostmask)),), tokens[1:]
    base = _ip(tokens[0])
    if len(tokens) > 1 and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[1]):
        wild = _ip(tokens[1])
        if not _contiguous(wild):
            ace.noncontiguous.append(f"{tokens[0]} {tokens[1]}")
        return ((base & ~wild & FULL, wild),), tokens[2:]
    if standard:
        return ((base, 0),), tokens[1:]
    raise ValueError("extended ACE address without wildcard")


def parse_ace(acl: str, acl_type: str, line: str, groups: tuple[dict, dict]) -> Ace | None:
    net_groups, svc_groups = groups
    tokens = line.split()
    seq = ""
    if tokens and tokens[0].isdigit():
        seq, tokens = tokens[0], tokens[1:]
    if not tokens or tokens[0].lower() not in ("permit", "deny"):
        return None
    ace = Ace(acl=acl, acl_type=acl_type, seq=seq, action=tokens[0].lower(), raw=" ".join(([seq] if seq else []) + tokens))
    rest = tokens[1:]
    ace.log = any(t.lower() in ("log", "log-input") for t in rest)
    if any(t.lower() in _UNMODELLED_OPTIONS for t in rest):
        ace.modelled = False
    try:
        if acl_type == "standard":
            ace.src, rest = _parse_address(rest, ace, net_groups, standard=True)
            return ace
        proto_token = rest[0].lower()
        services_from_group = None
        if proto_token == "object-group":
            services_from_group = svc_groups.get(rest[1])
            if services_from_group is None:
                ace.modelled = False
                ace.problems.append(f"unresolved service object-group {rest[1]}")
            rest = rest[2:]
            proto = None
        else:
            proto = PROTOCOLS.get(proto_token, int(proto_token) if proto_token.isdigit() else -1)
            if proto == -1:
                ace.modelled = False
                return ace
            rest = rest[1:]
        ace.src, rest = _parse_address(rest, ace, net_groups, standard=False)
        sport = None
        if proto in (6, 17):
            sport, rest = _parse_port_op(rest)
        ace.dst, rest = _parse_address(rest, ace, net_groups, standard=False)
        dport = None
        if proto in (6, 17):
            dport, rest = _parse_port_op(rest)
        established = any(t.lower() == "established" for t in rest)
        if services_from_group is not None:
            ace.services = services_from_group or [Service(None)]
        else:
            ace.services = [Service(proto, sport, dport, established)]
    except (ValueError, IndexError):
        ace.modelled = False
    return ace


def parse_acls(cfg) -> dict[str, dict]:
    """Return {acl_name: {"type", "aces": [Ace], "line"}} for numbered and named IPv4 ACLs."""
    blocks = cfg.metadata.get("ios_blocks", [])
    groups = parse_object_groups(blocks)
    acls: dict[str, dict] = {}
    for block in blocks:
        m = re.match(r"(?i)^ip\s+access-list\s+(standard|extended)\s+(\S+)\s*$", block["header"])
        if m:
            kind, name = m.group(1).lower(), m.group(2)
            entry = acls.setdefault(name, {"type": kind, "aces": [], "line": block["line_no"]})
            for line in block["lines"]:
                if line.lower().startswith("remark"):
                    continue
                ace = parse_ace(name, kind, line, groups)
                if ace:
                    entry["aces"].append(ace)
            continue
        m = re.match(r"(?i)^access-list\s+(\d+)\s+(.*)$", block["header"])
        if m:
            number, body = m.group(1), m.group(2)
            if body.lower().startswith(("remark", "dynamic")):
                continue
            n = int(number)
            kind = "standard" if (1 <= n <= 99 or 1300 <= n <= 1999) else "extended"
            entry = acls.setdefault(number, {"type": kind, "aces": [], "line": block["line_no"]})
            ace = parse_ace(number, kind, body, groups)
            if ace:
                entry["aces"].append(ace)
    return acls


# ======================================================================= usage context
_CONTEXT_PATTERNS = [
    ("traffic", re.compile(r"(?i)^ip\s+access-group\s+(\S+)\s+(in|out)\b")),
    ("management", re.compile(r"(?i)^(?:ipv6\s+)?access-class\s+(\S+)\s+(in|out)\b")),
    ("route", re.compile(r"(?i)^distribute-list\s+(?!prefix\b)(?!route-map\b)(\S+)")),
    ("route", re.compile(r"(?i)^neighbor\s+\S+\s+distribute-list\s+(\S+)\s+(?:in|out)\b")),       # BGP per-neighbour filter
    ("management", re.compile(r"(?i)^ntp\s+access-group\s+\S+\s+(\S+)")),
    ("management", re.compile(r"(?i)^snmp-server\s+community\s+\S+(?:\s+view\s+\S+)?(?:\s+(?:ro|rw))?(?:\s+ipv6\s+\S+)?\s+(?!(?:ro|rw|view|ipv6)\b)(\S+)\s*$")),
    ("management", re.compile(r"(?i)^snmp-server\s+group\s+.*\baccess\s+(?:ipv6\s+\S+\s+)?(\S+)")),
    ("management", re.compile(r"(?i)^snmp-server\s+tftp-server-list\s+(\S+)")),
    ("management", re.compile(r"(?i)^ip\s+http\s+access-class\s+(?:ipv4\s+)?(\S+)")),
    ("management", re.compile(r"(?i)^login\s+quiet-mode\s+access-class\s+(\S+)")),
    ("nat", re.compile(r"(?i)^ip\s+nat\s+.*\blist\s+(\S+)")),
    ("classification", re.compile(r"(?i)^match\s+access-group\s+(?:name\s+)?(\S+)")),
    ("crypto", re.compile(r"(?i)^match\s+address\s+(\S+)")),
]


def acl_contexts(cfg) -> dict[str, dict]:
    """Map ACL name -> {"contexts": set, "bindings": [(context, where, line)]}."""
    out: dict[str, dict] = {}
    route_map_users = set()
    for block in cfg.metadata.get("ios_blocks", []):
        header = block["header"]
        is_route_map = header.lower().startswith("route-map ")
        is_shut = any(l.strip().lower() == "shutdown" for l in block["lines"])
        for line in [header] + block["lines"]:
            if is_route_map:
                m = re.match(r"(?i)^match\s+ip\s+address\s+(?!prefix-list)(.+)$", line)
                if m:
                    for name in m.group(1).split():
                        out.setdefault(name, {"contexts": set(), "bindings": []})
                        out[name]["contexts"].add("route")
                        out[name]["bindings"].append(("route", header, line))
                    route_map_users.add(header)
                    continue
            for context, rx in _CONTEXT_PATTERNS:
                m = rx.match(line)
                if m:
                    name = m.group(1)
                    if context == "crypto" and not header.lower().startswith("crypto map"):
                        continue
                    entry = out.setdefault(name, {"contexts": set(), "bindings": []})
                    entry["contexts"].add(context)
                    where = header if header != line else "global"
                    entry["bindings"].append((context, where + (" (shutdown)" if is_shut else ""), line))
                    break
    return out


# ======================================================================= analysis helpers
def broadest(addresses: tuple) -> int:
    """Smallest prefix length among the entries (0 = any). Non-contiguous counts by wildcard bit count."""
    lengths = []
    for _, wild in addresses:
        p = prefix_len(wild)
        lengths.append(p if p is not None else 32 - bin(wild).count("1"))
    return min(lengths) if lengths else 32


def services_matching(ace: Ace, catalogue: dict) -> list[str]:
    """Explicit service permits only: rules with no port restriction are reported by the any-service check."""
    hits = []
    for svc in ace.services:
        if svc.proto not in (6, 17) or svc.dport is None:
            continue
        for (proto, port), label in catalogue.items():
            if proto == svc.proto and any(lo <= port <= hi for lo, hi in svc.dport):
                hits.append(f"{label} ({PROTOCOL_NAMES.get(proto, proto)}/{port})")
    return sorted(set(hits))


def coverage_analysis(aces: list[Ace], limit: int = 4000) -> list[tuple[Ace, Ace]]:
    """For each ACE, the first earlier ACE that fully covers it (redundant if same action, shadowed otherwise)."""
    results = []
    window = aces[:limit]

    def hull(entries):
        # Every address an entry matches lies in [base & ~wild, base | wild]; if A covers B, A's interval holds B's.
        return (min((b & ~w & FULL) for b, w in entries), max((b | w) for b, w in entries)) if entries else (FULL + 1, -1)

    hulls = [hull(a.src) + hull(a.dst) for a in window]
    for idx, later in enumerate(window):
        if not later.modelled:
            continue
        s0, s1, d0, d1 = hulls[idx]
        for j in range(idx):
            e = hulls[j]
            if e[0] <= s0 and e[1] >= s1 and e[2] <= d0 and e[3] >= d1 and window[j].covers(later):
                results.append((later, window[j]))
                break
    return results


def describe(ace: Ace) -> str:
    services = []
    for s in ace.services:
        if s.proto is None:
            services.append("any IP")
        else:
            name = PROTOCOL_NAMES.get(s.proto, str(s.proto))
            dport = "any" if s.dport is None else ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in s.dport)
            services.append(f"{name}/{dport}" if s.proto in (6, 17) else name)
    src = ", ".join(fmt_addr(a) for a in ace.src[:3]) + ("…" if len(ace.src) > 3 else "")
    dst = ", ".join(fmt_addr(a) for a in ace.dst[:3]) + ("…" if len(ace.dst) > 3 else "")
    return f"seq {ace.seq or '-'}: {ace.action} {src} -> {dst} [{'; '.join(services[:4])}]{' log' if ace.log else ''}"
