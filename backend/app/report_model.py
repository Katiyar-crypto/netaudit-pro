"""Report content model shared by the HTML and PDF reports.

Everything a reader sees in both formats (narrative, top risks, domain matrix,
ordering) is computed here once, so the two reports always tell the same story.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from datetime import datetime

from . import __version__
from .models import AuditResult, Finding

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CLOSED = {"closed", "false positive"}
DOMAIN_PRIORITY = {name: i for i, name in enumerate([
    "Network Filtering", "Firewall Policy", "Management Access", "Authentication", "Privilege Management",
    "Routing Security", "SNMP", "Access Control", "Logging", "Time Synchronization", "IPv4 Hardening",
    "Layer 2 Security", "System Services"])}
COVERAGE_STATUSES = ["Pass", "Fail", "Manual Review", "Not Assessed", "Not Applicable"]

# Print-safe severity colours. Severity is always shown with its label; colour is never the only cue.
SEVERITY_COLOURS = {"Critical": "#b3261e", "High": "#d4581a", "Medium": "#c08a00", "Low": "#3d6fb0",
                    "Informational": "#7b8490"}
COVERAGE_COLOURS = {"Pass": "#2f7d4f", "Fail": "#b3261e", "Manual Review": "#c08a00",
                    "Not Assessed": "#7b8490", "Not Applicable": "#c9ced6"}


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def is_open(f: Finding) -> bool:
    return f.status.lower() not in CLOSED


def ordered_findings(result: AuditResult) -> list[tuple]:
    """(device, finding) pairs ordered by severity, then rule, then device."""
    pairs = [(d, f) for d in result.files for f in d.findings]
    return sorted(pairs, key=lambda p: (SEVERITY_RANK.get(p[1].severity, 9), p[1].rule_id, p[0].filename))


def device_name(device) -> str:
    return device.hostname or device.filename


def human_date(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%d %B %Y, %H:%M UTC")
    except ValueError:
        return iso


SEVERITY_GUIDE = [
    ("Critical", "Directly exposes the device or network to compromise, for example plaintext credentials or unrestricted management access.", 0.40),
    ("High", "A significant weakness an attacker could use with little effort, such as traffic filters that permit all traffic.", 0.20),
    ("Medium", "Weakens a security control or removes a layer of defence; fix in the normal change cycle.", 0.07),
    ("Low", "Hardening and hygiene gaps with limited direct impact.", 0.02),
    ("Informational", "Context for the analyst, such as a recognised platform that has no rule pack. Not scored.", 0.0),
]


def build(result: AuditResult) -> dict:
    pairs = ordered_findings(result)
    open_pairs = [(d, f) for d, f in pairs if is_open(f)]
    counts = Counter(f.severity for _, f in pairs)
    open_counts = Counter(f.severity for _, f in open_pairs)
    vendors = sorted({d.vendor for d in result.files})

    # Top risks: open findings, most severe first, then by exposure of the domain; one entry per rule for breadth.
    top, seen_rules = [], set()
    for d, f in sorted(open_pairs, key=lambda p: (SEVERITY_RANK.get(p[1].severity, 9), DOMAIN_PRIORITY.get(p[1].category, 99))):
        if f.severity == "Informational" or f.rule_id in seen_rules:
            continue
        top.append((d, f))
        seen_rules.add(f.rule_id)
        if len(top) == 8:
            break

    # Domain x severity matrix.
    matrix: OrderedDict[str, Counter] = OrderedDict()
    for _, f in sorted(pairs, key=lambda p: p[1].category):
        matrix.setdefault(f.category, Counter())[f.severity] += 1
    domains = sorted(matrix.items(), key=lambda kv: tuple(-kv[1][s] for s in SEVERITIES))

    cov = result.coverage_summary or {}
    cov_counts = cov.get("counts", {})
    manual_items = [(d, c) for d in result.files for c in (d.coverage or []) if c.get("status") == "Manual Review"]
    not_assessed = [(d, c) for d in result.files for c in (d.coverage or []) if c.get("status") == "Not Assessed"]

    # Executive narrative.
    parts = [f"{open_counts[s]} {s.lower()}" for s in SEVERITIES[:4] if open_counts[s]]
    scored_open = sum(open_counts[s] for s in SEVERITIES[:4])
    if parts:
        joined = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
        open_phrase = f"{joined} severity {'issue remains' if scored_open == 1 else 'issues remain'} open"
    else:
        open_phrase = "no scored issues remain open"
    info = open_counts["Informational"]
    lines = [
        f"NetAudit Pro reviewed {_plural(len(result.files), 'configuration file')} "
        f"({', '.join(vendors) or 'no recognised platform'}) using the {result.profile_name} profile.",
        f"The review recorded {_plural(len(pairs), 'finding')}; {open_phrase}"
        + (f", plus {_plural(info, 'informational observation')}." if info else "."),
        f"The overall posture is rated {result.risk_level.lower()} (risk score {result.risk_score} of 100), "
        "based on the most severe open finding and the number of open findings.",
    ]
    if top:
        names = [f"“{f.title}” on {device_name(d)}" for d, f in top[:3]]
        lines.append("The most significant issues are " + (", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else names[0]) + ".")
    if cov:
        lines.append(f"Automated checks produced a pass or fail result for {cov.get('coverage_percent', 0):.0f}% of the applicable controls; "
                     f"{_plural(int(cov_counts.get('Manual Review', 0)), 'control')} need analyst review and "
                     f"{_plural(int(cov_counts.get('Not Assessed', 0)), 'control')} were not assessed, including software vulnerability correlation.")

    return {
        "pairs": pairs, "open_pairs": open_pairs, "counts": counts, "open_counts": open_counts,
        "vendors": vendors, "top": top, "domains": domains, "coverage": cov, "coverage_counts": cov_counts,
        "manual_items": manual_items, "not_assessed": not_assessed, "narrative": lines,
        "generated": human_date(result.created_at), "version": __version__,
        "closed": len(pairs) - len(open_pairs),
        "severity_guide": SEVERITY_GUIDE,
        "frameworks": sorted((result.compliance_summary or {}).items(), key=lambda kv: (-kv[1], kv[0])),
    }


def evidence_with_lines(f) -> list[str]:
    """Evidence text prefixed with its line number in the uploaded file (blank for derived lines)."""
    lines = list(f.evidence_lines or [])
    out = []
    for i, text in enumerate(f.evidence):
        n = lines[i] if i < len(lines) else None
        out.append(f"{n:>5}  {text}" if n else f"{'':>5}  {text}")
    return out


VULN_STATUS_ORDER = {"affected": 0, "potentially_affected": 1, "manual_review": 2, "not_affected": 3}


def vulnerabilities(result) -> list[tuple]:
    rows = [(d, v) for d in result.files for v in d.vulnerabilities if v.get("status") != "not_affected"]
    return sorted(rows, key=lambda r: (VULN_STATUS_ORDER.get(r[1]["status"], 9), not r[1].get("kev"), -(r[1].get("cvss_score") or 0)))


def rule_limits(result) -> list[tuple]:
    """Rules that ran with ERROR or were NOT_ASSESSED, per device: they must be stated as limitations."""
    return [(d, r) for d in result.files for r in d.rule_results if r["outcome"] in ("ERROR", "NOT_ASSESSED")]


CIS_STATUS = {"PASS": "Pass", "FAIL": "Fail", "NOT_APPLICABLE": "Not applicable", "MANUAL": "Manual review"}
CIS_COLOURS = {"PASS": "#1f7a4d", "FAIL": "#b42318", "NOT_APPLICABLE": "#6c7682", "MANUAL": "#a15c00"}


def cis_devices(result) -> list:
    """Devices that have a CIS Benchmark result, with the summary rows for the report tables."""
    return [d for d in result.files if d.cis and d.cis.get("results")]


def cis_attribution() -> str:
    from .cis import ATTRIBUTION
    return ATTRIBUTION


DOC_TABLES = [
    ("interfaces", "Interfaces", [("name", "Interface"), ("description", "Description"), ("address", "Address"), ("vrf", "VRF / VDOM"),
                                  ("status", "Status"), ("switchport", "Switchport / role"), ("acl_in", "ACL in / admin access"), ("acl_out", "ACL out")]),
    ("routing", "Routing", [("process", "Process"), ("networks", "Networks / routes"), ("neighbors", "Neighbours"),
                            ("authentication", "Authentication"), ("passive", "Passive interfaces")]),
    ("users", "Local users", [("name", "User"), ("privilege", "Privilege"), ("credential", "Credential storage")]),
    ("aaa_servers", "AAA servers", [("type", "Type"), ("server", "Server"), ("address", "Address")]),
    ("lines", "Management lines", [("line", "Line"), ("transport_in", "Transport in"), ("access_class", "Access class"),
                                   ("exec_timeout", "Exec timeout"), ("login", "Login")]),
    ("acls", "Access lists", [("name", "ACL"), ("type", "Type"), ("entries", "Entries"), ("applied_to", "Applied to")]),
    ("services", "Management services", [("service", "Service"), ("setting", "Configuration")]),
]
