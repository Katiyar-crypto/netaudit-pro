"""Fortinet FortiOS: firewall policies, addresses, address groups, custom services and service groups.

Built from the parser's metadata (policies in configuration order, which is FortiOS evaluation order, per VDOM and
table). FortiOS policies without 'set action' deny: the default action is deny.
"""
from __future__ import annotations

import re

from .model import ICMP, ICMP6, PROTO_NUM, SCTP, TCP, UDP, AddrSet, FwRule, RuleBase, SvcSet, Tokens, parse_ip, whole

# FortiOS predefined services, used when the backup does not list them (backups list only changed defaults).
PREDEFINED = {
    "ALL": SvcSet(any=True), "ALL_TCP": SvcSet.of([(TCP, 1, 65535)]), "ALL_UDP": SvcSet.of([(UDP, 1, 65535)]),
    "ALL_ICMP": SvcSet.of([whole(ICMP)]), "ALL_ICMP6": SvcSet.of([whole(ICMP6)]), "PING": SvcSet.of([whole(ICMP)]),
    "HTTP": SvcSet.of([(TCP, 80, 80)]), "HTTPS": SvcSet.of([(TCP, 443, 443)]), "SSH": SvcSet.of([(TCP, 22, 22)]),
    "TELNET": SvcSet.of([(TCP, 23, 23)]), "FTP": SvcSet.of([(TCP, 21, 21)]), "TFTP": SvcSet.of([(UDP, 69, 69)]),
    "DNS": SvcSet.of([(TCP, 53, 53), (UDP, 53, 53)]), "NTP": SvcSet.of([(TCP, 123, 123), (UDP, 123, 123)]),
    "SNMP": SvcSet.of([(TCP, 161, 162), (UDP, 161, 162)]), "RDP": SvcSet.of([(TCP, 3389, 3389)]), "VNC": SvcSet.of([(TCP, 5900, 5900)]),
    "SMTP": SvcSet.of([(TCP, 25, 25)]), "SMTPS": SvcSet.of([(TCP, 465, 465)]), "IMAP": SvcSet.of([(TCP, 143, 143)]),
    "IMAPS": SvcSet.of([(TCP, 993, 993)]), "POP3": SvcSet.of([(TCP, 110, 110)]), "POP3S": SvcSet.of([(TCP, 995, 995)]),
    "LDAP": SvcSet.of([(TCP, 389, 389)]), "LDAP_UDP": SvcSet.of([(UDP, 389, 389)]), "SAMBA": SvcSet.of([(TCP, 139, 139)]),
    "SMB": SvcSet.of([(TCP, 445, 445)]), "MS-SQL": SvcSet.of([(TCP, 1433, 1434)]), "MYSQL": SvcSet.of([(TCP, 3306, 3306)]),
    "SYSLOG": SvcSet.of([(UDP, 514, 514)]), "KERBEROS": SvcSet.of([(TCP, 88, 88), (UDP, 88, 88)]), "BGP": SvcSet.of([(TCP, 179, 179)]),
    "DHCP": SvcSet.of([(UDP, 67, 68)]), "NFS": SvcSet.of([(TCP, 111, 111), (TCP, 2049, 2049), (UDP, 111, 111), (UDP, 2049, 2049)]),
}


def tokens(value: str) -> list[str]:
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', value or "")]


def _portrange(spec: str, proto: int) -> list[tuple]:
    out = []
    for part in spec.split():
        dst = part.split(":", 1)[0]
        a, _, b = dst.partition("-")
        if a.isdigit():
            out.append((proto, int(a), int(b) if b.isdigit() else int(a)))
    return out


class Objects:
    def __init__(self, objects: list[dict], vdom: str):
        self.addr: dict[str, dict] = {}
        self.addrgrp: dict[str, list[str]] = {}
        self.svc: dict[str, dict] = {}
        self.svcgrp: dict[str, list[str]] = {}
        for o in objects:
            if o.get("vdom") not in (vdom, None, "global"):
                continue
            sec, name, st = o.get("section", ""), o.get("name", ""), o.get("settings", {})
            if re.search(r"firewall (address6?)$", sec):
                self.addr[name] = st
            elif re.search(r"firewall addrgrp6?$", sec):
                self.addrgrp[name] = tokens(st.get("member", ""))
            elif sec.endswith("firewall service custom"):
                self.svc[name] = st
            elif sec.endswith("firewall service group"):
                self.svcgrp[name] = tokens(st.get("member", ""))

    def address(self, name: str, seen=None) -> AddrSet:
        if name.lower() == "all":
            return AddrSet(any=True)
        if name.lower() == "none":
            return AddrSet.of()
        if name in self.addrgrp:
            seen = seen or set()
            if name in seen:
                return AddrSet.of([], [name])
            seen.add(name)
            acc = AddrSet.of()
            for m in self.addrgrp[name]:
                acc = acc.union(self.address(m, seen))
            return acc
        st = self.addr.get(name)
        if st is None:
            r = parse_ip(name)
            return AddrSet.of([r]) if r else AddrSet.of([], [name])
        kind = st.get("type", "ipmask").strip('"')
        if kind in ("ipmask", "ipprefix") and (st.get("subnet") or st.get("ip6")):
            r = parse_ip((st.get("subnet") or st.get("ip6")).strip('"'))
            return AddrSet.of([r] if r else [], [] if r else [name])
        if kind in ("ipmask", "ipprefix"):
            return AddrSet(any=True)                    # no subnet set: FortiOS default 0.0.0.0/0
        if kind == "iprange" and st.get("start-ip") and st.get("end-ip"):
            r = parse_ip(f"{st['start-ip']}-{st.get('end-ip')}")
            return AddrSet.of([r] if r else [], [] if r else [name])
        return AddrSet.of([], [f"{kind}:{name}"])     # fqdn, geography, wildcard, dynamic, interface-subnet

    def service(self, name: str, seen=None) -> SvcSet:
        if name in self.svcgrp:
            seen = seen or set()
            if name in seen:
                return SvcSet.of([], [name])
            seen.add(name)
            acc = SvcSet.of()
            for m in self.svcgrp[name]:
                acc = acc.union(self.service(m, seen))
            return acc
        st = self.svc.get(name)
        if st is None:
            return PREDEFINED.get(name.upper(), SvcSet.of([], [name]))
        proto = st.get("protocol", "TCP/UDP/SCTP").strip('"').upper()
        if proto in ("ICMP", "ICMP6"):
            return SvcSet.of([whole(ICMP if proto == "ICMP" else ICMP6)])
        if proto == "IP":
            num = st.get("protocol-number", "0").strip('"')
            return SvcSet(any=True) if num in ("0", "") else SvcSet.of([whole(int(num))])
        items = _portrange(st.get("tcp-portrange", ""), TCP) + _portrange(st.get("udp-portrange", ""), UDP) + \
            _portrange(st.get("sctp-portrange", ""), SCTP)
        return SvcSet.of(items) if items else SvcSet.of([], [name])


def _set(p: dict, key: str) -> str:
    return p.get("settings", {}).get(key, "").strip('"').lower()


def build(cfg) -> list[RuleBase]:
    groups: dict[str, list[dict]] = {}
    for p in cfg.metadata.get("firewall_policies", []):
        if p.get("table", "firewall policy") in ("firewall policy", "firewall policy6", "firewall policy64", "firewall policy46"):
            groups.setdefault(f"{p.get('vdom') or 'root'}|{p.get('table')}", []).append(p)
    multi = cfg.metadata.get("multi_vdom", False)
    objs_cache: dict[str, Objects] = {}
    bases = []
    for key, pols in groups.items():
        vdom, table = key.split("|", 1)
        objs = objs_cache.setdefault(vdom, Objects(cfg.metadata.get("firewall_objects", []), vdom))
        rules = []
        for p in pols:
            st = p.get("settings", {})
            why = ""
            if any(_set(p, k) == "enable" for k in ("srcaddr-negate", "dstaddr-negate", "service-negate")):
                why = "negated match"
            if any(_set(p, k) == "enable" for k in ("internet-service", "internet-service-src")):
                why = why or "internet-service database match"
            src = AddrSet.of()
            for n in tokens(st.get("srcaddr", "")) + tokens(st.get("srcaddr6", "")):
                src = src.union(objs.address(n))
            dst = AddrSet.of()
            for n in tokens(st.get("dstaddr", "")) + tokens(st.get("dstaddr6", "")):
                dst = dst.union(objs.address(n))
            svc = SvcSet.of()
            for n in tokens(st.get("service", "")):
                svc = svc.union(objs.service(n))
            action = "allow" if _set(p, "action") in ("accept", "ipsec") else "deny"
            extra = {"users": Tokens.of(tokens(st.get("users", "")) + tokens(st.get("groups", ""))),
                     "schedule": Tokens.of(tokens(st.get("schedule", "")) or ["always"], wildcards=("always",))}
            label = (f"[{vdom}] " if multi else "") + f"policy {p.get('policy_id')}"
            rules.append(FwRule(label=label, line=p.get("line"), action=action, src=src, dst=dst, svc=svc,
                                zones_from=Tokens.of(tokens(st.get("srcintf", ""))), zones_to=Tokens.of(tokens(st.get("dstintf", ""))),
                                extra=extra, enabled=_set(p, "status") != "disable", logged=_set(p, "logtraffic") != "disable",
                                unmodelled=why, raw=str(p.get("policy_id"))))
        bases.append(RuleBase(f"{'VDOM ' + vdom + ' ' if multi else ''}{table}", rules))
    return bases
