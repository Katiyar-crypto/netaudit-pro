"""Rule engine entry points for Cisco IOS/IOS XE and FortiGate.

Rules emit :class:`Finding` objects with evidence lines and an affected
configuration section. Evidence is redacted centrally in :func:`audit_config`.
"""
from __future__ import annotations

import re

from .cisco_acl_rules import audit_cisco_acls
from .cisco_extended import audit_cisco_extended, blocks, _listing
from .cisco_mgmt_rules import audit_cisco_management
from .cisco_routing import audit_routing
from .models import Finding
from .parser import (CISCO_IOS, FORTIGATE, RECOGNISED_WITHOUT_RULES, ParsedConfig,
                     _fortios_tokens)
from .redaction import redact_line

MAX_EVIDENCE = 8


def _finding(rule_id, title, severity, category, description, impact, recommendation, evidence,
             section="", max_evidence=MAX_EVIDENCE):
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category,
                   description=description, impact=impact, recommendation=recommendation,
                   evidence=[str(x) for x in evidence[:max_evidence]], section=section)


def re_match(pattern, value):
    return bool(re.search(pattern, value, re.I))


def redact_secrets(lines):
    """Kept for backwards compatibility; use :mod:`app.redaction`."""
    return [redact_line(x) for x in lines]


# =================================================================== Cisco IOS / IOS XE
def audit_cisco(cfg: ParsedConfig, chain: bool = True) -> list[Finding]:
    t = cfg.raw
    out: list[Finding] = []

    for block in blocks(cfg, r"^line\s+vty\b"):
        telnet = [x for x in block["lines"] if re_match(r"^transport\s+input\s+.*\btelnet\b", x)]
        if telnet:
            out.append(_finding("CISCO-001", "Telnet permitted on VTY lines", "High", "Management Access",
                f"VTY range '{block['header']}' permits Telnet, which does not encrypt management traffic.",
                "Credentials and administrative sessions may be intercepted on an untrusted network.",
                "Remove Telnet from VTY transport input and permit SSH only: 'transport input ssh'.",
                [block["header"]] + telnet, block["header"]))

    http_lines = [x.strip() for x in cfg.lines if re_match(r"^\s*ip http server\s*$", x)]
    if http_lines:
        out.append(_finding("CISCO-002", "HTTP management server enabled", "High", "Management Access",
            "The IOS HTTP server is enabled without TLS.",
            "Management credentials and session data may be transmitted without transport encryption.",
            "Configure 'no ip http server'. If web management is required, use 'ip http secure-server' with an access-class.",
            http_lines, "global"))

    snmp = [x.strip() for x in cfg.lines if re_match(r"^\s*snmp-server community\b", x)]
    if snmp:
        out.append(_finding("CISCO-003", "SNMP community strings configured", "High", "SNMP",
            "SNMP community strings indicate SNMPv1/v2c community-based access.",
            "Community strings travel in clear text and may permit unauthorized monitoring or configuration.",
            "Prefer SNMPv3 authPriv; restrict managers with an ACL and rotate any exposed community strings.",
            snmp, "global"))

    if not re.search(r"(?mi)^\s*service\s+password-encryption\b", t):
        explicit_off = re.search(r"(?mi)^\s*no\s+service\s+password-encryption\b", t)
        out.append(_finding("CISCO-004", "Service password encryption not enabled", "Medium", "Authentication",
            "Service password-encryption is explicitly disabled." if explicit_off else
            "The configuration does not contain the 'service password-encryption' directive.",
            "Line and legacy passwords may remain in clear text in configuration backups. Type 7 is obfuscation, not strong encryption.",
            "Configure 'service password-encryption', use type 8/9 secrets and centralized AAA, and protect configuration backups.",
            [explicit_off.group(0).strip()] if explicit_off else ["No 'service password-encryption' directive found"], "global"))

    if not re.search(r"(?mi)^\s*banner\s+(motd|login|exec)\b", t):
        out.append(_finding("CISCO-005", "Login banner not configured", "Low", "Access Control",
            "No MOTD, login, or exec banner was identified.",
            "Users may not receive an authorized-use notice before accessing the device.",
            "Configure an organization-approved warning banner ('banner login ^C … ^C').",
            ["No banner motd/login/exec line found"], "global"))

    remote_log = re.search(r"(?mi)^\s*logging\s+(?:host\s+\S+|(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-f]*:[0-9a-f:]+)", t)
    if not remote_log:
        out.append(_finding("CISCO-006", "Remote logging destination not identified", "Medium", "Logging",
            "No remote syslog destination was identified.",
            "Security events may be unavailable centrally, reducing detection and investigation capability.",
            "Configure 'logging host <collector>' with an appropriate 'logging trap' severity and protected transport.",
            ["No 'logging host' or 'logging <address>' destination found"], "global"))

    if not re.search(r"(?mi)^\s*ntp\s+server\b", t):
        out.append(_finding("CISCO-007", "NTP server not configured", "Low", "Time Synchronization",
            "No NTP server statement was identified.",
            "Inconsistent device time complicates event correlation and incident investigation.",
            "Configure approved, redundant NTP sources ('ntp server <ip> key <n>').",
            ["No ntp server statement found"], "global"))

    # CDP is ENABLED by default on IOS/IOS XE; only "no cdp run" disables it globally.
    if not re.search(r"(?mi)^\s*no\s+cdp\s+run\b", t):
        explicit = re.search(r"(?mi)^\s*cdp\s+run\b", t)
        out.append(_finding("CISCO-008", "CDP not disabled globally", "Low", "Information Exposure",
            "Cisco Discovery Protocol is enabled globally" + (" (explicit 'cdp run')." if explicit else
            "; 'no cdp run' is not configured and CDP is enabled by default."),
            "Device identity, software version and topology information may be disclosed on connected segments.",
            "Configure 'no cdp run', or disable CDP on untrusted interfaces with 'no cdp enable' where it is operationally required.",
            (["cdp run"] if explicit else ["'no cdp run' not present (platform default: enabled)"])
            + [f"{b['header']}: cdp enable" for b in blocks(cfg, r"^interface\s+") if any(l.strip().lower() == "cdp enable" for l in b["lines"])][:10],
            "global"))

    for block in blocks(cfg, r"^line\s+vty\b"):
        if not any(re.search(r"(?i)^(?:ipv6\s+)?access-class\s+\S+\s+in\b", x) for x in block["lines"]):
            out.append(_finding("CISCO-010", "VTY lines lack an inbound access-class restriction", "Medium", "Management Access",
                f"VTY range '{block['header']}' has no inbound access-class restriction.",
                "Management access may be reachable from a wider set of source addresses than intended.",
                "Apply a dedicated ACL to every VTY range with 'access-class <ACL> in'.",
                [block["header"]] + block["lines"], block["header"]))

    out.extend(_cisco_aaa_findings(cfg))
    if chain:
        out.extend(audit_cisco_acls(cfg))
        out.extend(audit_routing(cfg))
        out.extend(audit_cisco_extended(cfg))
        out.extend(audit_cisco_management(cfg))
        from .cisco_hardening import audit_cisco_hardening
        out.extend(audit_cisco_hardening(cfg))
    return out


def _cisco_aaa_findings(cfg: ParsedConfig) -> list[Finding]:
    out = []
    raw = cfg.raw
    if re.search(r"(?mi)^\s*aaa\s+new-model\b", raw) is None:
        out.append(_finding("CISCO-015", "AAA new-model not configured", "Medium", "Authentication",
            "The configuration does not contain the AAA new-model directive.",
            "Centralized authentication, authorization and accounting are not available for administrative access.",
            "Enable 'aaa new-model' with approved authentication and authorization methods and a tested break-glass account.",
            ["No aaa new-model directive found"], "global"))
    elif re.search(r"(?mi)^\s*aaa\s+authentication\s+login\b", raw) is None:
        out.append(_finding("CISCO-016", "AAA login authentication method not identified", "Medium", "Authentication",
            "AAA new-model is enabled, but no 'aaa authentication login' method list was identified.",
            "Administrative login authentication is not explicitly tied to an approved identity source.",
            "Configure 'aaa authentication login default group <servers> local' and validate console access.",
            ["aaa new-model present; no aaa authentication login statement found"], "global"))
    if not re.search(r"(?mi)^\s*enable\s+(?:algorithm-type\s+\S+\s+)?secret\b", raw):
        out.append(_finding("CISCO-017", "Enable secret not configured", "High", "Privilege Management",
            "No enable secret statement was identified.",
            "Privileged EXEC access may rely on weaker or externally managed controls.",
            "Configure 'enable algorithm-type scrypt secret <value>' (or type 8/9) or an approved AAA authorization model.",
            ["No enable secret statement found"], "global"))
    if re.search(r"(?mi)^\s*enable\s+password\b", raw):
        out.append(_finding("CISCO-018", "Legacy enable password configured", "Medium", "Privilege Management",
            "An enable password statement is present.",
            "Legacy enable password storage is weaker than secret-based configuration.",
            "Migrate to 'enable secret' and remove the legacy 'enable password' after validation.",
            ["enable password directive detected; credential value withheld"], "global"))
    return out


# =================================================================== FortiGate
def _forti_tokens(value: str) -> set[str]:
    return {x.lower() for x in _fortios_tokens(value)}


_MATCH_DIMS = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule")
_WILDCARDS = {"all", "any"}


def _policy_match_fields(policy: dict) -> dict:
    cached = policy.get("_match")
    if cached is None:
        settings = policy.get("settings", {})
        cached = {k: frozenset(_forti_tokens(settings.get(k, ""))) for k in _MATCH_DIMS}
        policy["_match"] = cached
    return cached


def _field_covers(previous, later) -> bool:
    if not previous or not later:
        return False
    if previous & _WILDCARDS:
        return True
    return later <= previous


def _policy_covers(previous: dict, later: dict) -> bool:
    a, b = _policy_match_fields(previous), _policy_match_fields(later)
    if any(not a[k] or not b[k] for k in _MATCH_DIMS):
        return False
    return all(_field_covers(a[k], b[k]) for k in _MATCH_DIMS)


def _policy_signature(policy: dict) -> tuple:
    settings = policy.get("settings", {})
    keys = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule",
            "action", "status", "nat", "poolname", "ippool")
    return tuple((k, tuple(sorted(_forti_tokens(settings.get(k, "")))) if k not in ("action", "status", "nat") else
                  settings.get(k, "").strip('"').lower()) for k in keys)


def _setting(policy: dict, key: str) -> str:
    return policy.get("settings", {}).get(key, "").strip('"').lower()


def _is_active(policy: dict) -> bool:
    return _setting(policy, "status") != "disable"


def _policy_label(policy: dict, multi_vdom: bool) -> str:
    return (f"[{policy.get('vdom')}] " if multi_vdom else "") + f"policy {policy.get('policy_id')}"


def _forti_policy_advanced_findings(cfg: ParsedConfig) -> list[Finding]:
    out = []
    multi = cfg.metadata.get("multi_vdom", False)
    by_vdom: dict[str, list[dict]] = {}
    for p in cfg.metadata.get("firewall_policies", []):
        if _is_active(p):
            by_vdom.setdefault(f"{p.get('vdom')}|{p.get('table')}", []).append(p)

    for _, active in by_vdom.items():
        seen = {}
        for p in active:
            sig = _policy_signature(p)
            if sig in seen:
                earlier = seen[sig]
                out.append(_finding("FGT-009", "Duplicate firewall policy detected", "Medium", "Firewall Policy",
                    "This policy has the same parsed traffic match and action attributes as an earlier policy.",
                    "Duplicate rules increase policy complexity and make reviews and changes error-prone.",
                    "Confirm whether both rules are required; consolidate after validating hit counts, logging, NAT and schedule.",
                    [f"Earlier policy ID: {earlier.get('policy_id')}", f"Duplicate policy ID: {p.get('policy_id')}"],
                    _policy_label(p, multi)))
            else:
                seen[sig] = p

        # Indexed shadow analysis. An earlier policy covers a later one only if, in every match
        # dimension, it contains all of the later policy's tokens or a wildcard. Candidates are the
        # intersection of per-token posting lists, so the expensive comparison runs on few pairs.
        postings: dict[tuple[str, str], set[int]] = {}
        wildcard: dict[str, set[int]] = {k: set() for k in _MATCH_DIMS}
        for idx, later in enumerate(active):
            fields = _policy_match_fields(later)
            if idx and all(fields[k] for k in _MATCH_DIMS):
                candidates = None
                for dim in _MATCH_DIMS:
                    exact = None
                    for token in fields[dim]:
                        hits = postings.get((dim, token), set())
                        exact = set(hits) if exact is None else exact & hits
                        if not exact:
                            break
                    dim_set = (exact or set()) | wildcard[dim]
                    candidates = dim_set if candidates is None else candidates & dim_set
                    if not candidates:
                        break
                for c in sorted(candidates or ()):
                    earlier = active[c]
                    if _policy_covers(earlier, later):
                        out.append(_finding("FGT-010", "Potentially shadowed firewall policy", "Medium", "Firewall Policy",
                            "An earlier enabled policy matches every traffic dimension parsed for this later policy.",
                            "The later rule may never receive traffic because the earlier rule is evaluated first.",
                            "Validate FortiOS policy evaluation, zones, schedules, group expansion, central NAT and hit counters before reordering.",
                            [f"Earlier policy ID: {earlier.get('policy_id')} (action: {_setting(earlier, 'action') or 'not parsed'})",
                             f"Later policy ID: {later.get('policy_id')} (action: {_setting(later, 'action') or 'not parsed'})"],
                            _policy_label(later, multi)))
                        break
            for dim in _MATCH_DIMS:
                if fields[dim] & _WILDCARDS:
                    wildcard[dim].add(idx)
                for token in fields[dim]:
                    postings.setdefault((dim, token), set()).add(idx)
    return out


def _object_members(obj: dict) -> list[str]:
    return _fortios_tokens(obj.get("settings", {}).get("member", ""))


def _forti_object_relationship_findings(cfg: ParsedConfig) -> list[Finding]:
    objects = cfg.metadata.get("firewall_objects", [])
    policies = cfg.metadata.get("firewall_policies", [])
    multi = cfg.metadata.get("multi_vdom", False)
    if not objects:
        return []

    def key(vdom, name):
        return (vdom or "root", name.lower())

    index = {key(o.get("vdom"), o["name"]): o for o in objects if o.get("name")}

    def resolve(vdom, name):
        return key(vdom, name) if key(vdom, name) in index else (key("global", name) if key("global", name) in index else None)

    edges: dict[tuple, list[tuple]] = {}
    dangling: dict[tuple, list[str]] = {}
    for obj in objects:
        k = key(obj.get("vdom"), obj["name"])
        edges[k] = []
        if obj.get("type") in ("address-group", "service-group", "vip-group"):
            for member in _object_members(obj):
                target = resolve(obj.get("vdom"), member)
                if target:
                    edges[k].append(target)
                elif member.lower() not in _WILDCARDS:
                    dangling.setdefault(k, []).append(member)

    roots = set()
    for obj in objects:
        if obj.get("type") == "vip-group":
            roots.update(t for t in edges[key(obj.get("vdom"), obj["name"])])
    for policy in policies:
        for field in ("srcaddr", "dstaddr", "service", "srcaddr6", "dstaddr6"):
            for token in _fortios_tokens(policy.get("settings", {}).get(field, "")):
                target = resolve(policy.get("vdom"), token)
                if target and token.lower() not in _WILDCARDS:
                    roots.add(target)

    reachable = set()
    stack = list(roots)
    while stack:
        node = stack.pop()
        if node in reachable:
            continue
        reachable.add(node)
        stack.extend(edges.get(node, []))

    cycles, completed = [], set()

    def detect(node, path, on_path):
        if node in on_path:
            cycles.append(path[path.index(node):] + [node])
            return
        if node in completed:
            return
        on_path.add(node)
        path.append(node)
        for child in edges.get(node, []):
            detect(child, path, on_path)
        path.pop()
        on_path.discard(node)
        completed.add(node)

    for obj in objects:
        if obj.get("type") in ("address-group", "service-group", "vip-group"):
            detect(key(obj.get("vdom"), obj["name"]), [], set())

    label = lambda k: (f"[{k[0]}] " if multi else "") + index[k]["name"]
    findings = []
    for parent_key, members in dangling.items():
        parent = index[parent_key]
        findings.append(_finding("FGT-012", "Object group references an unresolved member", "Medium", "Object Relationships",
            f"The {parent.get('type')} '{parent['name']}' references member(s) not found in the parsed object tables.",
            "A missing or renamed member can cause incomplete group membership or unexpected policy behavior. The object may also be defined in a section this parser does not support.",
            "Verify each member name against the complete FortiGate configuration before making changes.",
            [f"Parent object: {label(parent_key)}", f"Object type: {parent.get('type')}"] + [f"Unresolved member: {m}" for m in members],
            f"config {parent.get('section', 'firewall').replace('config ', '')} / {parent['name']}", max_evidence=MAX_EVIDENCE + 20))

    unique_cycles = set()
    for cycle in cycles:
        normalized = tuple(sorted(set(cycle)))
        if normalized in unique_cycles:
            continue
        unique_cycles.add(normalized)
        findings.append(_finding("FGT-013", "Circular object-group membership detected", "Medium", "Object Relationships",
            "A recursive object-group membership path was found in the parsed configuration.",
            "Circular references make policy intent difficult to reason about and may be rejected or handled unpredictably.",
            "Break the circular group dependency and verify all dependent firewall policies after the change.",
            ["Membership cycle: " + " -> ".join(label(k) for k in cycle[:7])], "object groups"))

    unreferenced = [k for k in index if k not in reachable]
    if unreferenced:
        findings.append(_finding("FGT-011", "Objects not referenced by parsed firewall policies", "Informational", "Object Hygiene",
            f"{len(unreferenced)} object(s) are not reachable from parsed firewall policy references or VIP-group members.",
            "Unreferenced objects add clutter, but may still be used by VPN, local-in policy, central NAT, SD-WAN or other features not analyzed here.",
            "Review references across the complete configuration before deleting or consolidating these objects.",
            _listing([f"Object: {label(k)} ({index[k].get('type')})" for k in sorted(unreferenced)], "object(s)"),
            "firewall objects", max_evidence=27))

    cfg.metadata["object_relationship_summary"] = {
        "objects": len(objects), "referenced_objects": len(reachable),
        "unreferenced_objects": len(unreferenced),
        "unresolved_members": sum(len(v) for v in dangling.values()), "cycles": len(unique_cycles),
    }
    return findings


def _forti_settings(cfg: ParsedConfig, path: str) -> list[dict]:
    return cfg.metadata.get("fortios_settings", {}).get(path, [])


def audit_fortigate(cfg: ParsedConfig) -> list[Finding]:
    out: list[Finding] = []
    multi = cfg.metadata.get("multi_vdom", False)

    # FGT-001: insecure admin protocols on IPv4 or IPv6 allowaccess.
    insecure = []
    for iface in cfg.metadata.get("fortios_interfaces", []):
        for key, settings in (("allowaccess", iface["settings"]), ("ip6-allowaccess", iface.get("ipv6", {}))):
            tokens = {t.lower() for t in _fortios_tokens(settings.get(key, ""))}
            bad = sorted(tokens & {"http", "telnet"})
            if bad:
                insecure.append(f"interface {iface['name']}: set {key} {settings.get(key)}")
    if insecure:
        out.append(_finding("FGT-001", "Insecure administrative access protocols allowed", "High", "Management Access",
            f"{len(insecure)} interface setting(s) allow HTTP or Telnet administrative access.",
            "Administrative sessions or credentials may be exposed to interception.",
            "Remove http and telnet from allowaccess/ip6-allowaccess ('set allowaccess ping https ssh'), restrict trusted hosts and use a dedicated management interface.",
            _listing(insecure, "interface setting(s)"), "config system interface", max_evidence=27))

    snmp_tables = _forti_settings(cfg, "system snmp community")
    if any(t["entries"] for t in snmp_tables):
        count = sum(len(t["entries"]) for t in snmp_tables)
        out.append(_finding("FGT-002", "SNMP community configured", "Medium", "SNMP",
            f"{count} SNMPv1/v2c community entr{'y is' if count == 1 else 'ies are'} configured.",
            "Weak community values or broad host access can expose device information.",
            "Prefer SNMPv3 users with authPriv; restrict SNMP hosts and rotate community strings.",
            ["SNMP community entries detected; community names withheld"], "config system snmp community"))

    policies = cfg.metadata.get("firewall_policies", [])
    no_comment, no_log = [], []
    for policy in policies:
        settings = policy.get("settings", {})
        action, active = _setting(policy, "action"), _is_active(policy)
        label = _policy_label(policy, multi)
        broad_fields = [k for k in ("srcaddr", "dstaddr", "service")
                        if _forti_tokens(settings.get(k, "")) & _WILDCARDS]
        # Broad scope only matters for policies that ALLOW traffic; an explicit deny-all is a good practice.
        if action == "accept" and active and len(broad_fields) >= 2:
            out.append(_finding("FGT-003", "Overly broad firewall policy scope", "High", "Firewall Policy",
                "An enabled accept policy uses the all object for multiple matching dimensions: " + ", ".join(broad_fields) + ".",
                "The policy may permit traffic from broader sources, to broader destinations, or across more services than required.",
                "Replace all objects with narrowly scoped address and service objects and document the business justification.",
                [f"Policy ID: {policy.get('policy_id')}"] + [f"set {k} {settings.get(k)}" for k in broad_fields], label))
        if action == "accept" and active:
            if not settings.get("comments"):
                no_comment.append(label)
            if _setting(policy, "logtraffic") in ("", "disable"):
                no_log.append(f"{label}: logtraffic {settings.get('logtraffic', '[not configured]')}")
            if _setting(policy, "schedule") == "always" and _forti_tokens(settings.get("service", "")) & _WILDCARDS:
                out.append(_finding("FGT-008", "Always-on accept policy permits all services", "High", "Firewall Policy",
                    "An enabled accept policy uses schedule always and service ALL.",
                    "The policy allows any service at any time, increasing exposure if source and destination are also broad.",
                    "Limit services to approved ports/protocols and use a restricted schedule where justified.",
                    [f"Policy ID: {policy.get('policy_id')}", 'set schedule "always"', f"set service {settings.get('service')}"], label))
    if no_comment:
        out.append(_finding("FGT-006", "Accepted firewall policies lack a description", "Low", "Firewall Governance",
            f"{len(no_comment)} enabled accept polic{'y has' if len(no_comment) == 1 else 'ies have'} no comments field.",
            "The business purpose and owner of these rules may be difficult to establish during review.",
            "Add a policy comment identifying business purpose, owner and change/review reference.",
            _listing(no_comment, "policies"), "config firewall policy", max_evidence=27))
    if no_log:
        out.append(_finding("FGT-007", "Traffic logging not enabled on accept policies", "Medium", "Logging",
            f"{len(no_log)} enabled accept polic{'y does' if len(no_log) == 1 else 'ies do'} not explicitly enable traffic logging.",
            "Reduced traffic visibility hinders monitoring, incident investigation and policy review.",
            "Set 'logtraffic all' (or 'utm' per logging policy) on accept policies, in line with storage and privacy requirements.",
            _listing(no_log, "policies"), "config firewall policy", max_evidence=27))

    # FGT-004: a log section only counts when its status is explicitly enabled. Full backups always
    # contain "config log fortianalyzer setting" even when the integration is disabled.
    log_paths = [p for p in cfg.metadata.get("fortios_settings", {})
                 if re.match(r"^log\s+(?:syslogd\d?|fortianalyzer\d?|fortianalyzer-cloud|fortiguard)\s+setting$", p)]
    enabled_logs = [p for p in log_paths for t in _forti_settings(cfg, p) if _setting({"settings": t["settings"]}, "status") == "enable"]
    if not enabled_logs:
        out.append(_finding("FGT-004", "Central logging not enabled", "Medium", "Logging",
            "No syslog, FortiAnalyzer or FortiGuard log destination with 'set status enable' was identified.",
            "Security events may not be centrally retained or correlated.",
            "Configure 'config log syslogd setting' or 'config log fortianalyzer setting' with 'set status enable' and verify delivery.",
            [f"config {p}: status not enabled" for p in log_paths] or ["No log syslogd/fortianalyzer/fortiguard setting section found"],
            "config log"))

    # FGT-005: FortiOS synchronises time with FortiGuard by default (ntpsync enable); only an explicit
    # disable without an alternative is a finding.
    ntp = _forti_settings(cfg, "system ntp")
    if any(_setting({"settings": t["settings"]}, "ntpsync") == "disable" for t in ntp):
        out.append(_finding("FGT-005", "NTP synchronization disabled", "Low", "Time Synchronization",
            "'config system ntp' explicitly sets 'ntpsync disable'.",
            "Incorrect device time affects event correlation, certificate validation and incident response.",
            "Set 'ntpsync enable' with approved NTP servers ('set type custom' and 'config ntpserver').",
            ["config system ntp", "set ntpsync disable"], "config system ntp"))

    advanced = _forti_policy_advanced_findings(cfg)
    out.extend(advanced)
    out.extend(_forti_object_relationship_findings(cfg))
    out.extend(_forti_rulebase_findings(cfg, {f.section for f in advanced if f.rule_id == "FGT-010"}))
    out.extend(_forti_admin_hardening(cfg))
    return out


def _forti_admin_hardening(cfg: ParsedConfig) -> list[Finding]:
    """FGT-017/018/019. Backups list only changed settings, so a missing setting means the FortiOS default."""
    from .cis.fortinet import fortios_statements
    st = [t for t, _ in fortios_statements(cfg.raw)]
    get = lambda table, key: next((t.split(f"set {key} ", 1)[1].strip('" ') for t in st if t.startswith(f"{table}: set {key} ")), None)  # noqa: E731
    out = []
    if get("system password-policy", "status") != "enable":
        out.append(_finding("FGT-017", "Administrator password policy not enabled", "Low", "Authentication",
            "'config system password-policy' is not enabled (the FortiOS default is disabled), so administrator passwords have no length, "
            "complexity or expiry requirements.", "Short or simple administrator passwords are accepted.",
            "Enable the password policy with a minimum length of 14 and character requirements, applied to admin passwords.",
            ["system password-policy: status " + (get("system password-policy", "status") or "disable (default)")]))
    if get("system global", "pre-login-banner") != "enable":
        out.append(_finding("FGT-018", "No pre-login banner", "Low", "Management Access",
            "The pre-login disclaimer is not enabled (the FortiOS default).",
            "Users are not warned before logging in that access is restricted and monitored, which can weaken legal action after misuse.",
            "Enable the pre-login banner and set its text under 'config system replacemsg admin pre_admin-disclaimer-text'.",
            ["system global: pre-login-banner " + (get("system global", "pre-login-banner") or "disable (default)")]))
    thr = get("system global", "admin-lockout-threshold")
    dur = get("system global", "admin-lockout-duration")
    t, d = int(thr) if thr and thr.isdigit() else 3, int(dur) if dur and dur.isdigit() else 60
    if t > 3 or d < 900:
        out.append(_finding("FGT-019", "Weak administrator lockout", "Low", "Authentication",
            f"Administrators are locked out after {t} failed logins for {d} seconds (FortiOS defaults: 3 attempts, 60 seconds).",
            "A short lockout lets an attacker keep guessing administrator passwords with little delay.",
            "Lock out after 3 failed attempts for at least 900 seconds.",
            [f"system global: admin-lockout-threshold {t}{'' if thr else ' (default)'}",
             f"system global: admin-lockout-duration {d}{'' if dur else ' (default)'}"]))
    return out


def _forti_rulebase_findings(cfg: ParsedConfig, already: set[str]) -> list[Finding]:
    """FGT-014/015/016 from the range-based rule-base engine (app/rulebase). Policies FGT-010 already reports by
    object name are skipped, so each covered policy is reported once."""
    from .rulebase import _names as _rb_names, anomalies, coverage, fortios, risky_from_any
    out = []
    for rb in fortios.build(cfg):
        blocked = set()
        for c in coverage(rb):
            if c.later.label in already:
                if c.conflict and c.earlier.action == "deny":
                    blocked.add(id(c.later))
                continue
            later, earlier = c.later, c.earlier
            pair = [f"Earlier policy ID: {earlier.raw} (action: {'accept' if earlier.action == 'allow' else 'deny'}; {earlier.describe()})",
                    f"Later policy ID: {later.raw} (action: {'accept' if later.action == 'allow' else 'deny'}; {later.describe()})"]
            if c.conflict:
                if earlier.action == "deny":
                    blocked.add(id(later))
                out.append(_finding("FGT-014", "Firewall policy never applied: covered by an earlier policy with the opposite action", "Medium",
                    "Firewall Policy",
                    f"Every address and service this policy matches is already matched by earlier policy {earlier.raw}, which has the opposite "
                    f"action, so this policy's {'accept' if later.action == 'allow' else 'deny'} never applies.",
                    "Traffic the policy was written to accept is denied, or traffic it was written to deny is accepted.",
                    "Decide which action is intended, then move this policy above the earlier one or delete it. Check hit counts first.",
                    pair, later.label))
            else:
                out.append(_finding("FGT-015", "Redundant firewall policy: covered by an earlier policy with the same action", "Low",
                    "Firewall Policy",
                    f"Every address and service this policy matches is already matched by earlier policy {earlier.raw} with the same action.",
                    "Redundant policies make the rule base longer and harder to review.",
                    "Delete the redundant policy after confirming its hit count is zero.", pair, later.label))
        an = anomalies(rb)
        act = lambda r: "accept" if r.action == "allow" else "deny"
        for c in an.combination:
            if c.later.label in already:
                continue
            ids = ", ".join(e.raw for e in c.earlier[:8]) + (f" and {len(c.earlier) - 8} more" if len(c.earlier) > 8 else "")
            ev = [f"Earlier policy ID: {e.raw} (action: {act(e)}; {e.describe()})" for e in c.earlier[:8]] + \
                 [f"Later policy ID: {c.later.raw} (action: {act(c.later)}; {c.later.describe()})", f"Split by: {c.dimension}"]
            if c.conflict:
                if any(e.action == "deny" for e in c.earlier):
                    blocked.add(id(c.later))
                out.append(_finding("FGT-014", "Firewall policy never applied: covered by earlier policies with the opposite action", "Medium",
                    "Firewall Policy",
                    f"Every address and service this policy matches is already matched by earlier policies {ids} taken together, and at least one "
                    f"has the opposite action, so this policy's {act(c.later)} never applies.",
                    "Traffic the policy was written to accept is denied, or traffic it was written to deny is accepted.",
                    "Decide which action is intended, then move this policy above the earlier ones or delete it. Check hit counts first.",
                    ev, c.later.label))
            else:
                out.append(_finding("FGT-015", "Redundant firewall policy: covered by earlier policies with the same action", "Low",
                    "Firewall Policy",
                    f"Every address and service this policy matches is already matched by earlier policies {ids} taken together, all with the same action.",
                    "Redundant policies make the rule base longer and harder to review.",
                    "Delete the redundant policy after confirming its hit count is zero.", ev, c.later.label))
        for p in an.upward:
            if p.first.label in already:
                continue
            out.append(_finding("FGT-015", "Redundant firewall policy: covered by a later policy with the same action", "Low",
                "Firewall Policy",
                f"Policy {p.first.raw} is covered by later policy {p.second.raw}, which has the same action, and no policy between them handles "
                f"this traffic differently. Removing {p.first.raw} leaves the policy outcome unchanged.",
                "Redundant policies make the rule base longer and harder to review.",
                "Delete the redundant policy after confirming its hit count and comparing its logging and security profiles with the later policy.",
                [f"Redundant policy ID: {p.first.raw} (action: {act(p.first)}; {p.first.describe()})",
                 f"Later covering policy ID: {p.second.raw} (action: {act(p.second)}; {p.second.describe()})"], p.first.label))
        for p in an.correlation:
            out.append(_finding("FGT-020", "Firewall policies overlap with opposite actions (correlation)", "Low", "Firewall Policy",
                f"Policy {p.second.raw} partly overlaps earlier policy {p.first.raw}, which has the opposite action. For the overlapping traffic "
                f"the earlier policy's {act(p.first)} applies, decided by policy order.",
                "The outcome for the overlapping traffic depends on policy order rather than an explicit decision, and reordering changes it.",
                "Decide the intended action for the overlap and add a narrower policy above both that states it.",
                [f"Earlier policy ID: {p.first.raw} (action: {act(p.first)}; {p.first.describe()})",
                 f"Later policy ID: {p.second.raw} (action: {act(p.second)}; {p.second.describe()})"], p.second.label))
        for r, names in risky_from_any(rb):
            if id(r) in blocked:
                continue
            out.append(_finding("FGT-016", "Accept policy opens clear-text or administrative services from any source", "Medium",
                "Firewall Policy",
                f"Policy {r.raw} accepts {_rb_names(names)} from any source address ({r.describe()}).",
                "Credentials and data cross the network unencrypted, and administration services are exposed to every source.",
                "Restrict the source addresses to the networks that need the service, and replace clear-text services with encrypted ones.",
                [f"Policy ID: {r.raw}", f"Services: {_rb_names(names)}", f"Match: {r.describe()}"], r.label))
    return out


# =================================================================== dispatch
def _pack(vendor: str):
    from .packs import pack_for
    return pack_for(vendor)


def audit_config(cfg: ParsedConfig, precomputed: list[Finding] | None = None) -> list[Finding]:
    """`precomputed` lets the 2.0 runner supply rule-family results while reusing platform notices and redaction."""
    if cfg.vendor == CISCO_IOS:
        findings = list(precomputed) if precomputed is not None else audit_cisco(cfg)
        mismatch = cfg.metadata.get("device_facts", {}).get("serial_mismatch")
        if mismatch:
            findings.append(_finding("GEN-003", "Configuration licence UDI does not match the chassis serial", "Informational", "Asset Integrity",
                "The 'license udi' serial in the configuration differs from the chassis serial reported by 'show inventory'.",
                "The configuration may have been copied from another device, or the chassis was replaced (RMA) without updating licensing; inventory and licensing records may be wrong.",
                "Confirm the hardware history, update the asset inventory and licensing, and check whether other settings were cloned from another device.",
                [f"license udi serial: {mismatch['license_udi_serial']}", f"chassis serial (show inventory): {mismatch['chassis_serial']}"], "global"))
    elif cfg.vendor == FORTIGATE:
        findings = list(precomputed) if precomputed is not None else audit_fortigate(cfg)
    elif _pack(cfg.vendor):
        from .packs.base import run_pack
        findings = list(precomputed) if precomputed is not None else run_pack(_pack(cfg.vendor), cfg.raw)[0]
    elif cfg.vendor in RECOGNISED_WITHOUT_RULES:
        findings = [_finding("GEN-002", f"{cfg.vendor} identified; rule pack not available in this release", "Informational", "Assessment Scope",
            f"The configuration was identified as {cfg.vendor}. No security rule pack for this platform is included in this release, so no controls were evaluated.",
            "No automated findings exist for this device. The absence of findings must not be read as a secure configuration.",
            "Assess this device manually or with a tool that supports the platform until a NetAudit rule pack is available.",
            [f"Detected platform: {cfg.vendor}" + (f" ({cfg.metadata.get('os_name')})" if cfg.metadata.get('os_name') else "")],
            "global")]
    else:
        findings = [_finding("GEN-001", "Vendor not recognized", "Informational", "Parsing",
            "The file did not match any supported platform identification pattern.",
            "Vendor-specific checks were not executed; the result is incomplete.",
            "Confirm the device vendor and upload a supported plain-text configuration backup.",
            ["Vendor detection returned Unknown"], "global")]
    # Central evidence redaction: no finding may carry a credential to the database or a report.
    # Descriptions too, inside the quotes where rules quote the offending configuration line. Titles are fixed text, and
    # plain English ("a password or a clear-text password") must not be masked.
    return [f.model_copy(update={"evidence": [redact_line(x) for x in f.evidence], "description": _redact_quoted(f.description)})
            for f in findings]


def _redact_quoted(text: str) -> str:
    return re.sub(r"'([^']+)'", lambda m: "'" + redact_line(m.group(1)) + "'", text)
