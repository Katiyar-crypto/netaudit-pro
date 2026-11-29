"""Cisco ASA: extended access lists, network and service objects, object-groups."""
from __future__ import annotations

import re

from ..acl_engine import PORT_NAMES
from .model import (ICMP, ICMP6, PORTED, PROTO_NUM, TCP, UDP, AddrSet, FwRule, RuleBase, SvcSet, Tokens, parse_ip, whole)

ASA_PORTS = {**PORT_NAMES, "aol": 5190, "citrix-ica": 1494, "ctiqbe": 2748, "cifs": 3020, "h323": 1720, "hostname": 101,
             "http": 80, "imap4": 143, "ldaps": 636, "lotusnotes": 1352, "netbios-ssn": 139, "pcanywhere-data": 5631,
             "pptp": 1723, "rsh": 514, "rtsp": 554, "sqlnet": 1521, "sip": 5060, "ssh": 22, "secureid-udp": 5510,
             "radius": 1645, "radius-acct": 1646, "kerberos": 750, "vxlan": 4789, "nfs": 2049, "rdp": 3389}
_NUM = r"(\d+)"


def _port(tok: str) -> int | None:
    if tok.isdigit():
        return int(tok)
    return ASA_PORTS.get(tok.lower())


def _port_op(tokens: list[str], i: int):
    """Port qualifier at tokens[i] -> ((lo, hi) list, next index) or (None, i) when there is none."""
    if i >= len(tokens):
        return None, i
    op = tokens[i].lower()
    if op == "eq" and i + 1 < len(tokens) and _port(tokens[i + 1]) is not None:
        p = _port(tokens[i + 1])
        return [(p, p)], i + 2
    if op == "range" and i + 2 < len(tokens):
        a, b = _port(tokens[i + 1]), _port(tokens[i + 2])
        if a is not None and b is not None:
            return [(a, b)], i + 3
    if op == "lt" and i + 1 < len(tokens) and _port(tokens[i + 1]) is not None:
        return [(0, _port(tokens[i + 1]) - 1)], i + 2
    if op == "gt" and i + 1 < len(tokens) and _port(tokens[i + 1]) is not None:
        return [(_port(tokens[i + 1]) + 1, 65535)], i + 2
    if op == "neq" and i + 1 < len(tokens) and _port(tokens[i + 1]) is not None:
        p = _port(tokens[i + 1])
        return [(0, p - 1), (p + 1, 65535)], i + 2
    return None, i


class Objects:
    def __init__(self, lines: list[str]):
        self.net: dict[str, AddrSet] = {}
        self.svc: dict[str, SvcSet] = {}           # object service / object-group service (protocol + ports)
        self.ports: dict[str, list] = {}            # object-group service NAME tcp|udp|tcp-udp: port-objects only
        self.port_proto: dict[str, list[int]] = {}
        self.proto: dict[str, list[int]] = {}       # object-group protocol
        self.defined: dict[str, int] = {}           # object name -> definition line
        self._groups: dict[str, tuple[str, list]] = {}
        cur, kind = None, None
        for n, raw in enumerate(lines, 1):
            line = raw.rstrip()
            m = re.match(r"^object\s+(network|service)\s+(\S+)", line)
            g = re.match(r"^object-group\s+(network|service|protocol|icmp-type)\s+(\S+)(?:\s+(tcp|udp|tcp-udp))?", line)
            if m:                                        # 'show run' repeats an object later for its NAT statement
                kind, cur = m.group(1), m.group(2)
                self.defined.setdefault(cur, n)
                self._groups.setdefault(cur, (f"object-{kind}", []))
                continue
            if g:
                kind, cur = g.group(1), g.group(2)
                self.defined.setdefault(cur, n)
                self._groups.setdefault(cur, (f"group-{kind}", []))
                if g.group(3):
                    self.port_proto[cur] = [TCP, UDP] if g.group(3) == "tcp-udp" else [PROTO_NUM[g.group(3)]]
                continue
            if cur and line.startswith(" "):
                self._groups[cur][1].append(line.strip())
            elif not line.startswith(" "):
                cur = None
        for name in self._groups:
            self._resolve(name, set())

    # -- resolution -------------------------------------------------------------------------------------
    def _resolve(self, name: str, seen: set):
        if name in seen or name not in self._groups:
            return
        seen.add(name)
        kind, body = self._groups[name]
        if kind in ("object-network", "group-network"):
            acc = AddrSet.of()
            for item in body:
                acc = acc.union(self._net_item(item, seen))
            self.net[name] = acc
        elif kind in ("object-service", "group-service"):
            if name in self.port_proto:                  # port group with a fixed protocol
                rng = []
                for item in body:
                    t = item.split()
                    if t[0] == "port-object":
                        r, _ = _port_op(t, 1)
                        rng += r or []
                    elif t[0] == "group-object" and len(t) > 1:
                        self._resolve(t[1], seen)
                        rng += self.ports.get(t[1], [])
                self.ports[name] = rng
                self.svc[name] = SvcSet.of([(p, lo, hi) for p in self.port_proto[name] for lo, hi in rng])
            else:
                acc = SvcSet.of()
                for item in body:
                    acc = acc.union(self._svc_item(item, seen))
                self.svc[name] = acc
        elif kind == "group-protocol":
            protos = []
            for item in body:
                t = item.split()
                if t[0] == "protocol-object" and len(t) > 1:
                    protos.append(t[1])
                elif t[0] == "group-object" and len(t) > 1:
                    self._resolve(t[1], seen)
                    protos += [str(p) for p in self.proto.get(t[1], [])]
            self.proto[name] = protos

    def _net_item(self, item: str, seen) -> AddrSet:
        t = item.split()
        if t[0] == "host" and len(t) >= 2:
            r = parse_ip(t[1])
            return AddrSet.of([r] if r else [], [] if r else [t[1]])
        if t[0] == "subnet" and len(t) >= 3:
            r = parse_ip(f"{t[1]} {t[2]}")
            return AddrSet.of([r] if r else [], [] if r else [item])
        if t[0] == "range" and len(t) >= 3:
            r = parse_ip(f"{t[1]}-{t[2]}")
            return AddrSet.of([r] if r else [], [] if r else [item])
        if t[0] == "fqdn":
            return AddrSet.of([], [f"fqdn:{t[-1]}"])
        if t[0] == "network-object":
            if len(t) >= 3 and t[1] == "host":
                r = parse_ip(t[2])
                return AddrSet.of([r] if r else [], [] if r else [t[2]])
            if len(t) >= 3 and t[1] == "object":
                self._resolve(t[2], seen)
                return self.net.get(t[2], AddrSet.of([], [t[2]]))
            if len(t) >= 3:
                r = parse_ip(f"{t[1]} {t[2]}")
                return AddrSet.of([r] if r else [], [] if r else [item])
            if len(t) == 2:
                r = parse_ip(t[1])                       # IPv6 prefix
                return AddrSet.of([r] if r else [], [] if r else [t[1]])
        if t[0] == "group-object" and len(t) > 1:
            self._resolve(t[1], seen)
            return self.net.get(t[1], AddrSet.of([], [t[1]]))
        return AddrSet.of()                              # description, nat ... carry no addresses

    def _svc_item(self, item: str, seen) -> SvcSet:
        t = item.split()
        head = t[0]
        if head == "group-object" and len(t) > 1:
            self._resolve(t[1], seen)
            return self.svc.get(t[1], SvcSet.of([], [t[1]]))
        if head == "service-object" and len(t) > 2 and t[1] == "object":
            self._resolve(t[2], seen)
            return self.svc.get(t[2], SvcSet.of([], [t[2]]))
        if head in ("service", "service-object") and len(t) > 1:
            return _svc_spec(t[1:])
        return SvcSet.of()


def _proto_items(proto: str) -> list[int] | None:
    p = proto.lower()
    if p in ("ip", "ipv4", "ipv6"):
        return None
    if p.isdigit():
        return [int(p)]
    if p == "tcp-udp":
        return [TCP, UDP]
    return [PROTO_NUM[p]] if p in PROTO_NUM else []


def _svc_spec(t: list[str]) -> SvcSet:
    """'tcp destination eq 80', 'tcp source eq 1 destination range 1 2', 'tcp eq 80' (old), 'icmp echo', 'ip'."""
    protos = _proto_items(t[0])
    if protos is None:
        return SvcSet(any=True)
    if not protos:
        return SvcSet.of([], [t[0]])
    i, dst = 1, None
    while i < len(t):
        if t[i] == "source":
            _, i = _port_op(t, i + 1)
            continue
        if t[i] == "destination":
            dst, i = _port_op(t, i + 1)
            continue
        r, j = _port_op(t, i)
        if r is not None:
            dst, i = r, j
            continue
        i += 1
    return SvcSet.of([(p, lo, hi) for p in protos for lo, hi in (dst if dst and p in PORTED else [(0, 65535)])])


def _address(t: list[str], i: int, objs: Objects):
    """Address operand at t[i] -> (AddrSet, next index, unmodelled reason)."""
    if i >= len(t):
        return None, i, "truncated entry"
    k = t[i].lower()
    if k in ("any", "any4", "any6"):
        return AddrSet(any=True) if k == "any" else AddrSet.of([(4, 0, (1 << 32) - 1)] if k == "any4" else [(6, 0, (1 << 128) - 1)]), i + 1, ""
    if k == "host" and i + 1 < len(t):
        r = parse_ip(t[i + 1])
        return AddrSet.of([r] if r else [], [] if r else [t[i + 1]]), i + 2, ""
    if k in ("object", "object-group") and i + 1 < len(t):
        name = t[i + 1]
        return objs.net.get(name, AddrSet.of([], [name])), i + 2, ""
    if k == "interface" and i + 1 < len(t):
        return AddrSet.of([], [f"interface:{t[i + 1]}"]), i + 2, ""
    if k in ("object-group-user", "user", "user-group", "security-group", "object-group-security"):
        return None, i + 2, "identity or security-group match"
    if i + 1 < len(t) and re.match(r"^\d+\.\d+\.\d+\.\d+$", t[i]) and re.match(r"^\d+\.\d+\.\d+\.\d+$", t[i + 1]):
        r = parse_ip(f"{t[i]} {t[i + 1]}")
        return AddrSet.of([r] if r else [], [] if r else [t[i]]), i + 2, ""
    r = parse_ip(t[i])                                   # IPv6 prefix
    if r:
        return AddrSet.of([r]), i + 1, ""
    return None, i + 1, f"address '{t[i]}' not understood"


def parse_ace(name: str, line_no: int, text: str, objs: Objects) -> FwRule | None:
    m = re.match(r"^access-list\s+(\S+)\s+(?:line\s+\d+\s+)?extended\s+(permit|deny)\s+(.*)$", text.strip(), re.I)
    if not m:
        return None
    t = m.group(3).split()
    action = "allow" if m.group(2).lower() == "permit" else "deny"
    i, why = 0, ""
    svc: SvcSet | None = None
    port_proto: list[int] = []
    head = t[0].lower() if t else ""
    if head in ("object", "object-group") and len(t) > 1:
        nm = t[1]
        if nm in objs.proto:
            port_proto = [p for x in objs.proto[nm] for p in (_proto_items(x) or [])]
            svc = SvcSet(any=True) if any(_proto_items(x) is None for x in objs.proto[nm]) else None
        elif nm in objs.svc:
            svc = objs.svc[nm]
        else:
            svc = SvcSet.of([], [nm])
        i = 2
    else:
        protos = _proto_items(head) if head else []
        if protos is None:
            svc = SvcSet(any=True)
        elif not protos:
            svc = SvcSet.of([], [head])
        else:
            port_proto = protos
        i = 1
    src, i, why1 = _address(t, i, objs)
    sport, i = _port_op(t, i)
    if sport is None and i < len(t) and t[i] == "object-group" and i + 1 < len(t) and t[i + 1] in objs.ports:
        i += 2                                          # source port group: ignored for matching (any source port assumed)
    dst, i, why2 = _address(t, i, objs)
    dport, j = _port_op(t, i)
    if dport is None and i + 1 < len(t) and t[i] == "object-group" and t[i + 1] in objs.ports:
        dport, j = objs.ports[t[i + 1]], i + 2
    i = j
    rest = [x.lower() for x in t[i:]]
    if svc is None:
        if port_proto:
            rng = dport if dport else [(0, 65535)]
            svc = SvcSet.of([(p, lo, hi) for p in port_proto for lo, hi in (rng if p in PORTED else [(0, 65535)])])
            if any(p in (ICMP, ICMP6) for p in port_proto) and rest and rest[0] not in ("log", "inactive", "time-range"):
                why = "ICMP type match"
        else:
            svc = SvcSet(any=True)
    if sport:
        why = why or "source-port match"
    if "time-range" in rest:
        why = why or "time-range"
    why = why1 or why2 or why
    if src is None or dst is None:
        src, dst = src or AddrSet.of(), dst or AddrSet.of()
    return FwRule(label=f"{name} line {line_no}", line=line_no, action=action, src=src, dst=dst, svc=svc,
                  enabled="inactive" not in rest, logged="log" in rest and "disable" not in rest, unmodelled=why, raw=text.strip())


def build(raw: str) -> list[RuleBase]:
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    objs = Objects(lines)
    bound = {m.group(1) for m in re.finditer(r"(?m)^access-group\s+(\S+)\s+(?:in|out|global)\b", raw)}
    acls: dict[str, list[FwRule]] = {}
    for n, line in enumerate(lines, 1):
        m = re.match(r"^access-list\s+(\S+)\s+(?:line\s+\d+\s+)?extended\s", line)
        if m:
            r = parse_ace(m.group(1), n, line, objs)
            if r:
                acls.setdefault(m.group(1), []).append(r)
    return [RuleBase(f"access-list {name}", rules, exposed=name in bound) for name, rules in acls.items()]


def unused_objects(raw: str) -> list[tuple[str, int]]:
    lines = raw.replace("\r\n", "\n").split("\n")
    objs = Objects(lines)
    out = []
    for name, n in objs.defined.items():
        rx = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])")
        used = any(rx.search(l) for i, l in enumerate(lines, 1) if i != n and not l.lstrip().startswith(("description",)))
        if not used:
            out.append((lines[n - 1].strip(), n))
    return out
