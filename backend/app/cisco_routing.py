"""Routing-protocol security checks evaluated per process, per interface and per peer.

A routing authentication control passes only when *every* interface (or
neighbor) that participates in the process is authenticated. One
authenticated interface never vouches for another.
"""
from __future__ import annotations

import ipaddress
import re

from .models import Finding
from .parser import ParsedConfig

FULL = 0xFFFFFFFF


def _f(rule_id, title, severity, category, description, impact, recommendation, evidence, section):
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category, description=description,
                   impact=impact, recommendation=recommendation, evidence=[str(x) for x in evidence[:30]], section=section)


def ipv4_interfaces(cfg: ParsedConfig) -> list[dict]:
    """Interfaces with their primary IPv4 address and effective administrative state (parent shutdown inherited)."""
    blocks = [b for b in cfg.metadata.get("ios_blocks", []) if re.match(r"(?i)^interface\s+\S+", b["header"])]
    shut = {b["header"].split(None, 1)[1]: any(l.strip().lower() == "shutdown" for l in b["lines"]) for b in blocks}
    out = []
    for b in blocks:
        name = b["header"].split(None, 1)[1].strip()
        parent = name.split(".")[0] if "." in name else None
        ip = mask = None
        for line in b["lines"]:
            m = re.match(r"(?i)^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
            if m:
                ip, mask = int(ipaddress.IPv4Address(m.group(1))), int(ipaddress.IPv4Address(m.group(2)))
                break
        out.append({"name": name, "ip": ip, "mask": mask, "lines": b["lines"],
                    "shutdown": shut.get(name, False) or bool(parent and shut.get(parent, False)),
                    "parent_shutdown": bool(parent and shut.get(parent, False)),
                    "loopback": bool(re.match(r"(?i)^(loopback|null|nve)", name)),
                    "vrf": next((l.split()[-1] for l in b["lines"] if re.match(r"(?i)^(?:ip\s+)?vrf\s+forwarding\s+\S+", l)), None),
                    "switchport": any(re.match(r"(?i)^switchport\b", l) for l in b["lines"])})
    return out


def _classful_wild(base: int) -> int:
    first = base >> 24
    return 0x00FFFFFF if first < 128 else 0x0000FFFF if first < 192 else 0x000000FF


def _network_matches(base: int, wild: int, ip: int) -> bool:
    return ((ip ^ base) & ~wild & FULL) == 0


def _passive(lines: list[str], ifname: str) -> bool:
    default = any(re.match(r"(?i)^passive-interface\s+default\s*$", l) for l in lines)
    explicit_off = any(re.match(rf"(?i)^no\s+passive-interface\s+{re.escape(ifname)}\s*$", l) for l in lines)
    explicit_on = any(re.match(rf"(?i)^passive-interface\s+{re.escape(ifname)}\s*$", l) for l in lines)
    return (default and not explicit_off) or explicit_on


def _participating(process_lines: list[str], interfaces: list[dict], with_area: bool):
    nets = []
    for line in process_lines:
        if with_area:
            m = re.match(r"(?i)^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\S+)", line)
            if m:
                nets.append((int(ipaddress.IPv4Address(m.group(1))), int(ipaddress.IPv4Address(m.group(2))), m.group(3)))
        else:
            m = re.match(r"(?i)^network\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+))?\s*$", line)
            if m:
                base = int(ipaddress.IPv4Address(m.group(1)))
                wild = int(ipaddress.IPv4Address(m.group(2))) if m.group(2) else _classful_wild(base)
                nets.append((base & ~wild & FULL, wild, None))
    result = []
    for iface in interfaces:
        if iface["ip"] is None or iface["vrf"]:
            continue
        for base, wild, area in nets:
            if _network_matches(base, wild, iface["ip"]):
                result.append((iface, area))
                break
    return result


def audit_routing(cfg: ParsedConfig) -> list[Finding]:
    raw = cfg.raw
    out: list[Finding] = []
    interfaces = ipv4_interfaces(cfg)
    have_ips = any(i["ip"] is not None for i in interfaces)
    blocks = cfg.metadata.get("ios_blocks", [])
    eigrp_processes = set()

    for block in blocks:
        header = block["header"]
        lines = block["lines"]
        joined = "\n".join(lines).lower()

        m = re.match(r"(?i)^router\s+eigrp\s+(\S+)", header)
        if m:
            asn = m.group(1)
            named = not asn.isdigit()
            if named:
                for am in re.finditer(r"(?im)^address-family\s+ipv4.*autonomous-system\s+(\d+)", "\n".join(lines)):
                    eigrp_processes.add(am.group(1))
                if not ("authentication mode" in joined and "authentication key-chain" in joined):
                    out.append(_f("CISCO-021", "EIGRP authentication not configured", "Medium", "Routing Security",
                        f"Named EIGRP process '{header}' has no af-interface authentication mode and key-chain.",
                        "EIGRP adjacencies can form without authentication, allowing route injection by an adjacent attacker.",
                        "Under each af-interface (or af-interface default) configure 'authentication mode hmac-sha-256 <key>' or a key-chain.",
                        [header], header))
                continue
            eigrp_processes.add(asn)
            participating = _participating(lines, interfaces, with_area=False)
            if have_ips and participating:
                missing = []
                for iface, _ in participating:
                    if iface["shutdown"] or iface["loopback"] or _passive(lines, iface["name"]):
                        continue
                    body = "\n".join(iface["lines"])
                    if not re.search(rf"(?im)^ip\s+authentication\s+key-chain\s+eigrp\s+{re.escape(asn)}\s+\S+", body):
                        missing.append(iface)
                if missing:
                    out.append(_f("CISCO-021", "EIGRP enabled on interfaces without authentication", "Medium", "Routing Security",
                        f"EIGRP AS {asn} runs on {len(missing)} active, non-passive interface(s) that have no 'ip authentication key-chain eigrp {asn}'.",
                        "A device on these links can form an unauthenticated adjacency and inject or withdraw routes.",
                        f"On each listed interface configure 'ip authentication mode eigrp {asn} md5' (or HMAC-SHA in named mode) and 'ip authentication key-chain eigrp {asn} <chain>', or make the interface passive if no neighbors are expected.",
                        [header] + [f"interface {i['name']} ({ipaddress.IPv4Address(i['ip'])}) - no AS {asn} key-chain" for i in missing], header))
            elif not re.search(rf"(?im)^\s*ip\s+authentication\s+key-chain\s+eigrp\s+{re.escape(asn)}\s+\S+", raw):
                out.append(_f("CISCO-021", "EIGRP authentication key-chain not identified", "Medium", "Routing Security",
                    f"EIGRP process '{header}' has no matching interface key-chain in the configuration (interface addressing was not available to evaluate per interface).",
                    "EIGRP adjacencies may form without authentication.",
                    "Configure 'ip authentication mode eigrp <as> md5' and 'ip authentication key-chain eigrp <as> <chain>' on every participating interface.",
                    [header], header))
            continue

        m = re.match(r"(?i)^router\s+ospf\s+(\S+)", header)
        if m:
            pid = m.group(1)
            area_auth = {am.group(1): am.group(2) or "simple" for am in
                         re.finditer(r"(?im)^area\s+(\S+)\s+authentication(?:\s+(message-digest))?\s*$", "\n".join(lines))}
            participating = _participating(lines, interfaces, with_area=True)
            for iface in interfaces:
                am = next((re.match(rf"(?i)^ip\s+ospf\s+{re.escape(pid)}\s+area\s+(\S+)", l) for l in iface["lines"]
                           if re.match(rf"(?i)^ip\s+ospf\s+{re.escape(pid)}\s+area\s+", l)), None)
                if am and all(iface is not p[0] for p in participating):
                    participating.append((iface, am.group(1)))
            if have_ips and participating:
                missing = []
                for iface, area in participating:
                    if iface["shutdown"] or iface["loopback"] or _passive(lines, iface["name"]):
                        continue
                    body = "\n".join(iface["lines"]).lower()
                    if re.search(r"(?m)^ip\s+ospf\s+authentication\s+null", body):
                        missing.append((iface, area, "authentication explicitly null"))
                        continue
                    iface_auth = re.search(r"(?m)^ip\s+ospf\s+authentication(?:\s+(?:message-digest|key-chain\s+\S+))?\s*$", body)
                    has_key = re.search(r"(?m)^ip\s+ospf\s+(?:message-digest-key|authentication-key|authentication\s+key-chain)\b", body)
                    if not ((iface_auth or (area in area_auth)) and has_key):
                        missing.append((iface, area, "no authentication type and key on the interface/area"))
                if missing:
                    out.append(_f("CISCO-019", "OSPF enabled on interfaces without authentication", "Medium", "Routing Security",
                        f"OSPF process {pid} runs on {len(missing)} active, non-passive interface(s) without complete authentication.",
                        "A device on these links can form an unauthenticated adjacency and inject or withdraw routes.",
                        "Configure 'ip ospf authentication message-digest' (or a key-chain with HMAC-SHA) and a key on each listed interface, or 'area <id> authentication message-digest' with per-interface keys.",
                        [header] + [f"interface {i['name']} (area {a}) - {why}" for i, a, why in missing], header))
            else:
                auth_present = (("area " in joined and "authentication" in joined)
                                or re.search(r"(?im)^\s*ip\s+ospf\s+(?:authentication|message-digest-key)\b", raw) is not None)
                if not auth_present:
                    out.append(_f("CISCO-019", "OSPF authentication not identified", "Medium", "Routing Security",
                        f"OSPF process '{header}' has no recognized process-level or interface-level authentication (interface addressing was not available to evaluate per interface).",
                        "OSPF adjacencies may form without cryptographic authentication.",
                        "Configure area or interface authentication (HMAC-SHA or MD5) on every OSPF-enabled interface.",
                        [header], header))
            continue

        m = re.match(r"(?i)^router\s+bgp\s+(\S+)", header)
        if m:
            neighbors, groups, members, passwords, shutdown = set(), set(), {}, set(), set()
            for line in lines:
                if (n := re.match(r"(?i)^neighbor\s+(\S+)\s+peer-group\s*$", line)):
                    groups.add(n.group(1))
                elif (n := re.match(r"(?i)^neighbor\s+(\S+)\s+peer-group\s+(\S+)", line)):
                    members[n.group(1)] = n.group(2)
                elif (n := re.match(r"(?i)^neighbor\s+(\S+)\s+remote-as\b", line)):
                    neighbors.add(n.group(1))
                elif (n := re.match(r"(?i)^neighbor\s+(\S+)\s+password\b", line)):
                    passwords.add(n.group(1))
                elif (n := re.match(r"(?i)^neighbor\s+(\S+)\s+shutdown\b", line)):
                    shutdown.add(n.group(1))
            peers = (neighbors | set(members)) - groups
            missing = sorted(p for p in peers if p not in passwords and members.get(p) not in passwords and p not in shutdown)
            if missing:
                out.append(_f("CISCO-020", "BGP neighbor authentication not configured", "Medium", "Routing Security",
                    f"BGP process '{header}' has {len(missing)} active peer(s) without a password on the neighbor or its peer-group.",
                    "BGP sessions without TCP-MD5/TCP-AO authentication are more exposed to spoofed resets and injection.",
                    "Configure 'neighbor <ip> password <secret>' (or TCP-AO where supported) for each peer or its peer-group.",
                    [f"Neighbor without password: {p}" for p in missing], header))

    # Authentication configured for a routing process that does not exist (stale configuration).
    stale = []
    for iface in interfaces:
        for line in iface["lines"]:
            m = re.match(r"(?i)^ip\s+authentication\s+(?:key-chain|mode)\s+eigrp\s+(\d+)\b", line)
            if m and m.group(1) not in eigrp_processes:
                stale.append(f"interface {iface['name']}: {line.split()[0]} {line.split()[1]} {line.split()[2]} eigrp {m.group(1)} (no 'router eigrp {m.group(1)}')")
    chains = {m.group(1) for m in re.finditer(r"(?im)^key\s+chain\s+(\S+)", raw)}
    undefined = []
    for iface in interfaces:
        for line in iface["lines"]:
            m = re.match(r"(?i)^ip\s+(?:authentication\s+key-chain\s+eigrp\s+\d+|ospf\s+authentication\s+key-chain)\s+(\S+)", line)
            if m and m.group(1) not in chains:
                undefined.append(f"interface {iface['name']}: key chain '{m.group(1)}' is not defined")
    if undefined:
        out.append(_f("CISCO-081", "Routing authentication references an undefined key chain", "Medium", "Routing Security",
            "Interfaces reference key chains that do not exist, so authentication cannot work as configured.",
            "Adjacencies may fail, or fall back to an unauthenticated state depending on platform behaviour.",
            "Define the referenced key chains or correct the interface configuration.",
            sorted(set(undefined)), "interfaces"))
    elif stale:
        out.append(_f("CISCO-081", "Routing authentication configured for a non-existent process", "Informational", "Configuration Hygiene",
            f"{len(set(stale))} interface statement(s) configure EIGRP authentication for an autonomous system that has no routing process on this device.",
            "Stale routing configuration obscures the real authentication posture and may hide a migration that was never completed.",
            "Remove the stale statements or complete the intended routing configuration.",
            sorted(set(stale)), "interfaces"))
    return out
