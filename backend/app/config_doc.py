"""Configuration documentation: what is configured, as auditors expect in an assessment report.

Built from the parsed configuration at audit time and stored with the device. Every value passes through the
redactor and the reused-secret mask, and no secret value is ever recorded (only its storage type).
"""
from __future__ import annotations

import ipaddress
import re

from .cisco_routing import ipv4_interfaces
from .parser import CISCO_IOS, FORTIGATE, ParsedConfig
from .redaction import mask_values, redact_line, shared_secret_values

SECRET_TYPES = {"0": "plain text", "5": "MD5 hash", "7": "reversible (type 7)", "8": "PBKDF2 hash", "9": "scrypt hash"}


def _clean(values: list[str]):
    def f(v) -> str:
        return mask_values(redact_line(str(v)), values) if v is not None else ""
    return f


def _blocks(cfg: ParsedConfig, pattern: str) -> list[dict]:
    rx = re.compile(pattern, re.I)
    return [b for b in cfg.metadata.get("ios_blocks", []) if rx.match(b["header"])]


def _prefix(ip: int, mask: int) -> str:
    try:
        return f"{ipaddress.IPv4Address(ip)}/{bin(mask).count('1')}"
    except ValueError:
        return ""


def document(cfg: ParsedConfig) -> dict:
    values = shared_secret_values(cfg.raw)
    c = _clean(values)
    if cfg.vendor == CISCO_IOS:
        return _cisco(cfg, c)
    if cfg.vendor == FORTIGATE:
        return _forti(cfg, c)
    from .packs import pack_for
    pack = pack_for(cfg.vendor)
    if pack and pack.document:
        doc = pack.document(pack.context(cfg.raw))
        return {k: [{f: c(v) for f, v in row.items()} for row in rows] for k, rows in doc.items() if rows}
    return {}


def _cisco(cfg: ParsedConfig, c) -> dict:
    raw = cfg.raw
    bindings = {b["interface"]: b["bindings"] for b in cfg.metadata.get("cisco_bindings", {}).get("interfaces", [])}
    ip_by_name = {i["name"]: i for i in ipv4_interfaces(cfg)}
    interfaces = []
    for b in _blocks(cfg, r"^interface\s+"):
        name = b["header"].split(None, 1)[1]
        body = [x.strip() for x in b["lines"]]
        desc = next((x[12:] for x in body if x.lower().startswith("description ")), "")
        info = ip_by_name.get(name)
        acl_in = [x["acl"] for x in bindings.get(name, []) if x.get("direction") == "in"]
        acl_out = [x["acl"] for x in bindings.get(name, []) if x.get("direction") == "out"]
        mode = next((x.split()[-1] for x in body if re.match(r"(?i)switchport mode\s", x)), "")
        interfaces.append({"name": name, "description": c(desc), "address": _prefix(info["ip"], info["mask"]) if info and info.get("ip") else "",
                           "vrf": c((info or {}).get("vrf") or next((x.split()[-1] for x in body if re.match(r"(?i)(?:ip )?vrf forwarding\s|vrf forwarding\s", x)), "")),
                           "status": "shut down" if any(x.lower() == "shutdown" for x in body) else "up (configured)",
                           "switchport": mode or ("yes" if any(x.lower().startswith("switchport") for x in body) else ""),
                           "acl_in": ", ".join(acl_in), "acl_out": ", ".join(acl_out)})
    routing = []
    for b in _blocks(cfg, r"^router\s+(?:ospf|eigrp|bgp|rip|isis)\b"):
        body = [x.strip() for x in b["lines"]]
        networks = [x for x in body if x.lower().startswith("network ")]
        neighbors = sorted({x.split()[1] for x in body if re.match(r"(?i)neighbor\s+\S+\s+remote-as\b", x)})
        routing.append({"process": c(b["header"]), "networks": len(networks), "neighbors": ", ".join(c(n) for n in neighbors[:20]),
                        "authentication": "configured" if any(re.search(r"(?i)\b(?:authentication|password)\b", x) for x in body) else "not in process block",
                        "passive": "default" if any(x.lower() == "passive-interface default" for x in body) else str(sum(1 for x in body if x.lower().startswith("passive-interface ")))})
    statics = re.findall(r"(?im)^\s*ip\s+route\s+(?:vrf\s+\S+\s+)?\S+\s+\S+", raw)
    if statics:
        routing.append({"process": "static routes", "networks": len(statics), "neighbors": "", "authentication": "", "passive": ""})
    users = []
    for m in re.finditer(r"(?im)^\s*username\s+(\S+)(.*)$", raw):
        rest = m.group(2)
        priv = re.search(r"privilege\s+(\d+)", rest)
        typ = re.search(r"\b(secret|password)\s+(\d)\s", rest + " ")
        kind = (typ.group(1) + ", " + SECRET_TYPES.get(typ.group(2), "type " + typ.group(2))) if typ else ("secret" if " secret " in rest + " " else "password" if " password " in rest + " " else "none")
        users.append({"name": c(m.group(1)), "privilege": priv.group(1) if priv else "1", "credential": kind})
    aaa_servers = [{"type": t.upper(), "server": c(n), "address": c(a or "")}
                   for t, n, a in re.findall(r"(?im)^\s*(tacacs|radius)\s+server\s+(\S+)(?:\n\s+address\s+ipv4\s+(\S+))?", raw)]
    aaa_servers += [{"type": t.upper(), "server": c(h), "address": c(h)} for t, h in re.findall(r"(?im)^\s*(tacacs|radius)-server\s+host\s+(\S+)", raw)]
    lines = []
    for b in _blocks(cfg, r"^line\s+(?:vty|con|aux)"):
        body = [x.strip() for x in b["lines"]]
        lines.append({"line": b["header"], "transport_in": next((x[16:] for x in body if x.lower().startswith("transport input ")), "default"),
                      "access_class": ", ".join(x.split()[1] for x in body if x.lower().startswith("access-class ")),
                      "exec_timeout": next((x[13:] for x in body if x.lower().startswith("exec-timeout ")), "default (10 min)"),
                      "login": next((x for x in body if x.lower().startswith("login")), "")})
    acl_refs: dict[str, list[str]] = {}
    for iface, bl in bindings.items():
        for x in bl:
            acl_refs.setdefault(x["acl"], []).append(f"{iface} {x.get('direction', '')}".strip())
    for v in cfg.metadata.get("cisco_bindings", {}).get("vty", []):
        for x in v["bindings"]:
            acl_refs.setdefault(x["acl"], []).append(f"{v['line']} {x.get('direction', '')}".strip())
    acls = [{"name": c(a["name"]), "type": a.get("acl_type", ""), "entries": len(a.get("entries", [])),
             "applied_to": ", ".join(acl_refs.get(a["name"], [])) or "not applied to an interface or line"} for a in cfg.metadata.get("cisco_acls", [])]
    def grab(rx):
        return [c(x) for x in re.findall(rx, raw)]
    services = [
        {"service": "SSH", "setting": ", ".join(grab(r"(?im)^\s*(ip ssh .+)$")) or "defaults"},
        {"service": "HTTP / HTTPS server", "setting": ", ".join(grab(r"(?im)^\s*((?:no )?ip http (?:secure-)?server)\s*$")) or "not configured"},
        {"service": "SNMP", "setting": f"{len(re.findall(r'(?im)^\s*snmp-server community ', raw))} community, "
                                      f"{len(re.findall(r'(?im)^\s*snmp-server group ', raw))} v3 group(s), {len(re.findall(r'(?im)^\s*snmp-server host ', raw))} trap host(s)"},
        {"service": "NTP servers", "setting": ", ".join(grab(r"(?im)^\s*ntp server (?:vrf \S+ )?(\S+)")) or "none"},
        {"service": "Syslog hosts", "setting": ", ".join(grab(r"(?im)^\s*logging (?:host )?(?:vrf \S+ )?(\d+\.\d+\.\d+\.\d+)")) or "none"},
        {"service": "AAA", "setting": ", ".join(grab(r"(?im)^\s*(aaa (?:new-model|authentication login \S+ .+|authorization exec \S+ .+|accounting exec \S+ .+))$")) or "not configured"},
        {"service": "Domain lookup", "setting": "disabled" if re.search(r"(?im)^\s*no ip domain[ -]lookup", raw) else "enabled (default)"},
    ]
    return {"interfaces": interfaces, "routing": routing, "users": users, "aaa_servers": aaa_servers, "lines": lines,
            "acls": acls, "services": services}


def _forti(cfg: ParsedConfig, c) -> dict:
    s = cfg.metadata.get("fortios_settings", {})
    interfaces = [{"name": c(i["name"]), "description": c(i["settings"].get("description", i["settings"].get("alias", ""))).strip('"'),
                   "address": c(i["settings"].get("ip", "")), "vrf": c(i.get("vdom", "")), "status": i["settings"].get("status", "up"),
                   "switchport": i["settings"].get("role", ""), "acl_in": c(i["settings"].get("allowaccess", "")), "acl_out": ""}
                  for i in cfg.metadata.get("fortios_interfaces", [])]
    policies = cfg.metadata.get("firewall_policies", [])
    def first(path, key):
        for entry in s.get(path, []):
            st = entry.get("settings", entry) if isinstance(entry, dict) else {}
            if key in st:
                return c(st[key])
        return ""
    services = [
        {"service": "Firewall policies", "setting": f"{len(policies)} ({sum(1 for p in policies if p['settings'].get('action') == 'accept')} accept)"},
        {"service": "Admin access on interfaces", "setting": "; ".join(f"{i['name']}: {i['acl_in']}" for i in interfaces if i["acl_in"]) or "none"},
        {"service": "Syslog", "setting": first("log syslogd setting", "server") or first("log syslogd setting", "status") or "not configured"},
        {"service": "NTP", "setting": first("system ntp", "ntpsync") or "default"},
        {"service": "Admin timeout", "setting": first("system global", "admintimeout") or "default"},
    ]
    return {"interfaces": interfaces, "routing": [], "users": [], "aaa_servers": [], "lines": [], "acls": [], "services": services,
            "interface_columns": {"acl_in": "Admin access", "switchport": "Role", "vrf": "VDOM"}}
