"""Audit enrichment that needs stored context: asset metadata, suppressions, cross-audit history,
vulnerability intelligence and snapshots. Runs after the pure engine, before the audit is saved."""
from __future__ import annotations

from datetime import date, datetime, timezone

from . import intel, snapshots
from .assessment import priority
from .database import db
from .findings import rescore
from .models import AuditResult, DeviceSummary, Finding

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def active_bundle(organization_id: str) -> dict | None:
    bundle_id = db.get_setting(organization_id, "active_bundle")
    return db.get_bundle(bundle_id) if bundle_id else None


def suppression_matches(s: dict, device: DeviceSummary, f: Finding, today: str) -> bool:
    if not s["active"] or s["rule_id"] != f.rule_id:
        return False
    if s["expires_at"] and s["expires_at"] < today:
        return False
    if s["asset_key"] and s["asset_key"] != device.asset_key:
        return False
    if s["section"] and s["section"].strip().lower() != (f.section or "").strip().lower():
        return False
    return True


def apply_suppressions(audit: AuditResult, project_id: str, require_approval: bool) -> int:
    today = date.today().isoformat()
    rules = [s for s in db.list_suppressions({project_id}, active_only=True) if not require_approval or s["approved_by"]]
    n = 0
    for device in audit.files:
        for f in device.findings:
            hit = next((s for s in rules if suppression_matches(s, device, f, today)), None)
            if hit and f.status in ("Open", ""):
                f.status = hit["status"]
                f.suppression_id = hit["suppression_id"]
                note = f"Suppressed by rule {hit['suppression_id'][:8]} ({hit['status']}): {hit['reason']}"
                f.analyst_note = (note + ("\n" + f.analyst_note if f.analyst_note else ""))[:2000]
                n += 1
    return n


def apply_priority(device: DeviceSummary) -> None:
    for f in device.findings:
        f.priority_score, f.priority_band, f.priority_factors = priority(f.severity, device.exposure, device.criticality)
    for v in device.vulnerabilities:
        sev = v["severity"] if v["severity"] in SEVERITY_ORDER else "Medium"
        weight = 1.0 if v["status"] in ("affected", "potentially_affected") else 0.5
        score, band, factors = priority(sev, device.exposure, device.criticality, kev=v["kev"],
                                        epss=v.get("epss"), epss_percentile=v.get("epss_percentile"))
        score = round(score * weight)
        # Exploit-likelihood chaining sets a floor: Critical class is at least P1, High at least P2 (docs/RESEARCH.md).
        floor = {"Critical": 75, "High": 50}.get(v.get("exploit_class", ""), 0) if weight == 1.0 else 0
        if score < floor:
            score = floor
            factors.append({"name": "exploit class", "value": v["exploit_class"], "weight": f"floor {floor}"})
        band = "P1" if score >= 75 else "P2" if score >= 50 else "P3" if score >= 25 else "P4"
        v["priority_score"], v["priority_band"], v["priority_factors"] = score, band, factors


def match_vulnerabilities(device: DeviceSummary, raw: str, bundle: dict | None) -> str:
    if not bundle:
        device.vulnerabilities = []
        return ""
    family, _, _ = intel.device_os(device.vendor, device.device_facts)
    if not family:
        device.vulnerabilities = []
        return ""
    matches, note = intel.match_device(device.vendor, device.device_facts, raw, db.bundle_records(bundle["bundle_id"], family), bundle)
    previous = {v["match_id"]: v for v in device.vulnerabilities}
    for m in matches:   # keep analyst workflow when matching again
        if m["match_id"] in previous:
            m["workflow_status"] = previous[m["match_id"]].get("workflow_status", "Open")
            m["analyst_note"] = previous[m["match_id"]].get("analyst_note", "")
    device.vulnerabilities = matches
    return note


def vulnerability_summary(audit: AuditResult, bundle: dict | None, notes: list[str]) -> dict:
    allm = [v for d in audit.files for v in d.vulnerabilities if v["status"] != "not_affected"]
    by_status: dict[str, int] = {}
    for v in allm:
        by_status[v["status"]] = by_status.get(v["status"], 0) + 1
    return {"matched": len(allm), "kev": sum(1 for v in allm if v["kev"]),
            "critical": sum(1 for v in allm if (v["cvss_score"] or 0) >= 9), "by_status": by_status,
            "by_exploit_class": {c: sum(1 for v in allm if v.get("exploit_class") == c) for c in ("Critical", "High", "Monitor", "Defer")},
            "epss_scored": sum(1 for v in allm if v.get("epss") is not None),
            "bundle_id": bundle["bundle_id"] if bundle else "", "bundle_version": bundle["bundle_version"] if bundle else "",
            "bundle_created": bundle["created_at_source"] if bundle else "", "notes": [n for n in notes if n],
            "evaluated": bool(bundle)}


def enrich(audit: AuditResult, uploads: list[tuple[str, str]], organization_id: str, project_id: str) -> AuditResult:
    audit.project_id = project_id
    bundle = active_bundle(organization_id)
    notes = []
    raw_by_name = dict(uploads)
    for device in audit.files:
        meta = db.device_meta(organization_id, device.asset_key)
        device.exposure, device.criticality = meta.get("exposure", "unknown"), meta.get("business_criticality", "Unassigned")
        note = match_vulnerabilities(device, raw_by_name.get(device.filename, ""), bundle)
        if note:
            notes.append(f"{device.hostname or device.filename}: {note}")
    require_approval = bool(db.get_setting(organization_id, "require_suppression_approval", False))
    apply_suppressions(audit, project_id, require_approval)
    fps = [f.fingerprint for d in audit.files for f in d.findings]
    seen = db.first_seen(project_id, fps)
    for d in audit.files:
        apply_priority(d)
        for f in d.findings:
            f.first_seen = seen.get(f.fingerprint, audit.created_at)
    audit.vulnerability_summary = vulnerability_summary(audit, bundle, notes)
    audit.intel_bundle = {"bundle_id": bundle["bundle_id"], "bundle_version": bundle["bundle_version"]} if bundle else {}
    rescore(audit)
    return audit


def after_save(audit: AuditResult, uploads: list[tuple[str, str]], organization_id: str, project_id: str) -> None:
    db.index_findings(audit.audit_id, project_id, audit.created_at, [f.fingerprint for d in audit.files for f in d.findings])
    if db.get_setting(organization_id, "snapshot_policy", "redacted") == "redacted":
        names = [d.filename for d in audit.files]
        for name, text in uploads:
            if name in names:
                snapshots.store(audit.audit_id, names.index(name), text)


def delta(baseline: AuditResult, current: AuditResult) -> dict:
    """Re-test comparison by fingerprint: fixed, still open, new."""
    def index(audit):
        out = {}
        for d in audit.files:
            for f in d.findings:
                out[f.fingerprint or f.finding_id] = (d, f)
        return out
    before, after = index(baseline), index(current)
    def row(d, f):
        return {"fingerprint": f.fingerprint, "finding_id": f.finding_id, "rule_id": f.rule_id, "title": f.title,
                "severity": f.severity, "device": d.hostname or d.filename, "section": f.section, "status": f.status}
    open_before = {k for k, (d, f) in before.items() if f.status not in ("Closed", "False Positive")}
    fixed = [row(*before[k]) for k in sorted(open_before - set(after))]
    new = [row(*after[k]) for k in sorted(set(after) - set(before))]
    still = [row(*after[k]) for k in sorted(open_before & set(after))]
    key = lambda r: (SEVERITY_ORDER.index(r["severity"]) if r["severity"] in SEVERITY_ORDER else 9, r["rule_id"])
    return {"baseline": {"audit_id": baseline.audit_id, "created_at": baseline.created_at, "risk_score": baseline.risk_score},
            "current": {"audit_id": current.audit_id, "created_at": current.created_at, "risk_score": current.risk_score},
            "fixed": sorted(fixed, key=key), "still_open": sorted(still, key=key), "new": sorted(new, key=key),
            "counts": {"fixed": len(fixed), "still_open": len(still), "new": len(new)},
            "generated_at": datetime.now(timezone.utc).isoformat()}


def apply_suppressions_for(audit: AuditResult, record: dict) -> int:
    """Apply one new suppression to an existing audit (its open matching findings)."""
    today = date.today().isoformat()
    n = 0
    for device in audit.files:
        for f in device.findings:
            if suppression_matches(record, device, f, today) and f.status in ("Open", ""):
                f.status, f.suppression_id = record["status"], record["suppression_id"]
                note = f"Suppressed by rule {record['suppression_id'][:8]} ({record['status']}): {record['reason']}"
                f.analyst_note = (note + ("\n" + f.analyst_note if f.analyst_note else ""))[:2000]
                n += 1
    return n
