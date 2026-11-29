"""Finding identity and audit re-scoring helpers."""
from __future__ import annotations

import hashlib

from .compliance import score_findings
from .models import AuditResult, DeviceSummary

WORKFLOW_STATUSES = {"Open", "In Progress", "Accepted Risk", "False Positive", "Closed"}
VERIFICATION_STATUSES = {"Pending", "Submitted", "Verified", "Rejected"}


def assign_finding_ids(device: DeviceSummary) -> DeviceSummary:
    """Give every finding a unique, deterministic ID.

    The ID is derived from the file name, rule, affected section and evidence, so
    re-auditing the same configuration yields the same IDs (useful for tracking a
    finding across audits), while two instances of one rule on different VTY
    ranges, interfaces or policies always get different IDs.
    """
    seen: set[str] = set()
    for finding in device.findings:
        if finding.finding_id and finding.finding_id not in seen:
            seen.add(finding.finding_id)
            continue
        material = "|".join([device.filename, finding.rule_id, finding.section, "\n".join(finding.evidence)])
        base = "NA-" + hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:10].upper()
        candidate, n = base, 2
        while candidate in seen:
            candidate, n = f"{base}-{n}", n + 1
        finding.finding_id = candidate
        seen.add(candidate)
    return device


def ensure_ids(audit: AuditResult) -> AuditResult:
    for device in audit.files:
        assign_finding_ids(device)
    return audit


def rescore(audit: AuditResult) -> AuditResult:
    """Recompute device and audit risk after workflow changes (Closed / False Positive stop counting)."""
    for device in audit.files:
        device.risk_score, device.risk_level = score_findings(device.findings)
    audit.risk_score, audit.risk_level = score_findings([f for d in audit.files for f in d.findings])
    counts = {s: 0 for s in ("Critical", "High", "Medium", "Low", "Informational")}
    for f in (f for d in audit.files for f in d.findings):       # findings can be added after the run (GEN-004/005)
        counts[f.severity] = counts.get(f.severity, 0) + 1
    audit.severity_counts, audit.total_findings = counts, sum(counts.values())
    return audit


def unique_filenames(names: list[str]) -> list[str]:
    """Disambiguate duplicate upload names so per-file results never overwrite each other."""
    seen: dict[str, int] = {}
    out = []
    for name in names:
        if name not in seen:
            seen[name] = 1
            out.append(name)
            continue
        seen[name] += 1
        stem, dot, ext = name.rpartition(".")
        candidate = f"{stem} ({seen[name]}).{ext}" if dot else f"{name} ({seen[name]})"
        while candidate in seen:
            seen[name] += 1
            candidate = f"{stem} ({seen[name]}).{ext}" if dot else f"{name} ({seen[name]})"
        seen[candidate] = 1
        out.append(candidate)
    return out
