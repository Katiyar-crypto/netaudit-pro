"""NetAudit 2.0 routes. Every route declares a role dependency and checks organization scope."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import tempfile
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from . import __version__, audit_service, intel, mfa, snapshots, stig
from .auth import ADMIN, ANY_ROLE, AUDIT_WRITERS, REVIEWERS, WORKFLOW_WRITERS, actor_name, verify_password
from .database import db
from .findings import ensure_ids, rescore
from .models import AuditResult
from .profiles import BUILTIN_RULES
from .remediation import script as remediation_script
from .scope import load_audit, org_scope, require_audit, require_project

router = APIRouter(prefix="/api")
VULN_WORKFLOW = {"Open", "In Progress", "Accepted Risk", "False Positive", "Mitigated", "Closed"}
MAX_UPLOAD = 200 * 1024 * 1024


def _download(body, media: str, name: str) -> Response:
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                     "X-Content-Type-Options": "nosniff"})


async def _read(upload: UploadFile, limit: int) -> bytes:
    data = await upload.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File is larger than {limit // (1024 * 1024)} MB.")
    return data


def _device(audit: AuditResult, filename: str):
    for i, d in enumerate(audit.files):
        if d.filename == filename:
            return i, d
    raise HTTPException(404, "Device not found in this audit.")


def _org_of_audit(audit_id: str) -> str:
    return db.project_organization(db.audit_project(audit_id)) or ""


# =================================================================== remediation, source, delta
@router.get("/audits/{audit_id}/remediation/{filename}")
def remediation_for_device(audit_id: str, filename: str, user=Depends(ANY_ROLE)):
    audit = load_audit(audit_id, user)
    _, d = _device(audit, filename)
    open_findings = [f for f in d.findings if f.status in ("Open", "In Progress")]
    text = remediation_script(d.hostname or d.filename, d.vendor, open_findings, datetime.now(timezone.utc).isoformat(), __version__)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", d.hostname or d.filename)
    return _download(text, "text/plain; charset=utf-8", f"remediation-{safe}.txt")


@router.get("/audits/{audit_id}/source/{filename}")
def source_view(audit_id: str, filename: str, start: int = 1, end: int = 0, user=Depends(WORKFLOW_WRITERS)):
    audit = load_audit(audit_id, user)
    index, _ = _device(audit, filename)
    lines = snapshots.load(audit_id, index)
    if lines is None:
        raise HTTPException(404, "No stored snapshot for this device (snapshots are off for this organization, or the audit predates 2.0).")
    start = max(1, start)
    end = len(lines) if end <= 0 else min(end, len(lines))
    if end - start > 5000:
        end = start + 5000
    return {"filename": filename, "total_lines": len(lines), "start": start, "end": end,
            "lines": [{"n": n, "text": lines[n - 1]} for n in range(start, end + 1)], "redacted": True}


@router.get("/audits/{audit_id}/delta")
def retest_delta(audit_id: str, baseline: str, user=Depends(ANY_ROLE)):
    current = load_audit(audit_id, user)
    base = load_audit(baseline, user)
    if db.audit_project(baseline) != db.audit_project(audit_id):
        raise HTTPException(422, "Both audits must belong to the same project.")
    return audit_service.delta(base, current)


@router.get("/audits/{audit_id}/delta.csv")
def retest_delta_csv(audit_id: str, baseline: str, user=Depends(ANY_ROLE)):
    result = retest_delta(audit_id, baseline, user)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Result", "Severity", "Rule", "Title", "Device", "Section", "Finding ID", "Status"])
    for kind in ("fixed", "still_open", "new"):
        for r in result[kind]:
            w.writerow([kind.replace("_", " "), r["severity"], r["rule_id"], _cell(r["title"]), _cell(r["device"]),
                        _cell(r["section"]), r["finding_id"], r["status"]])
    return _download(buf.getvalue(), "text/csv", f"netaudit-retest-{audit_id[:8]}.csv")


def _cell(v):
    v = str(v or "")
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


# =================================================================== suppressions
@router.get("/suppressions")
def list_suppressions(project_id: str | None = None, user=Depends(ANY_ROLE)):
    if project_id:
        require_project(user, project_id)
        ids = {project_id}
    else:
        scope = org_scope(user)
        ids = None if scope is None else db.projects_in(scope)
    return {"suppressions": db.list_suppressions(ids)}


@router.post("/suppressions")
def create_suppression(payload: dict = Body(...), actor=Depends(WORKFLOW_WRITERS)):
    audit_id, finding_id = str(payload.get("audit_id", "")), str(payload.get("finding_id", ""))
    status = payload.get("status")
    reason = str(payload.get("reason", "")).strip()
    scope_kind = payload.get("scope", "asset")
    expires = str(payload.get("expires_at", "") or "")[:10]
    if status not in ("Accepted Risk", "False Positive") or not reason or len(reason) > 1000 or scope_kind not in ("asset", "rule", "instance"):
        raise HTTPException(422, "Provide status (Accepted Risk or False Positive), a reason (max 1000) and scope (instance, asset or rule).")
    if expires:
        try:
            if date.fromisoformat(expires) <= date.today():
                raise ValueError
        except ValueError:
            raise HTTPException(422, "expires_at must be a future date (YYYY-MM-DD).")
    project_id = require_audit(actor, audit_id)
    audit = load_audit(audit_id, actor)
    hit = next(((d, f) for d in audit.files for f in d.findings if f.finding_id == finding_id), None)
    if not hit:
        raise HTTPException(404, "Finding not found.")
    d, f = hit
    org = db.project_organization(project_id)
    record = db.add_suppression({
        "project_id": project_id, "rule_id": f.rule_id, "status": status, "reason": reason, "expires_at": expires,
        "asset_key": "" if scope_kind == "rule" else d.asset_key, "section": f.section if scope_kind == "instance" else "",
        "created_by": actor_name(actor)})
    needs_approval = bool(db.get_setting(org, "require_suppression_approval", False))
    if not needs_approval:
        _apply_to_audit(audit_id, record)
    db.log_activity(actor_name(actor), "CREATE_SUPPRESSION", record["suppression_id"],
                    f"{f.rule_id} {status} scope={scope_kind}", organization_id=org)
    return {**record, "pending_approval": needs_approval}


def _apply_to_audit(audit_id: str, record: dict) -> None:
    def mutate(result_json):
        audit = ensure_ids(AuditResult.model_validate_json(result_json))
        audit_service.apply_suppressions_for(audit, record)
        return rescore(audit)
    db.mutate_audit(audit_id, mutate)


@router.post("/suppressions/{suppression_id}/approve")
def approve_suppression(suppression_id: str, actor=Depends(REVIEWERS)):
    s = db.get_suppression(suppression_id)
    if not s:
        raise HTTPException(404, "Suppression not found.")
    require_project(actor, s["project_id"])
    if s["created_by"] == actor_name(actor):
        raise HTTPException(403, "Separation of duties: a different user must approve this suppression.")
    db.update_suppression(suppression_id, approved_by=actor_name(actor), approved_at=datetime.now(timezone.utc).isoformat())
    db.log_activity(actor_name(actor), "APPROVE_SUPPRESSION", suppression_id, organization_id=db.project_organization(s["project_id"]))
    return {"status": "approved"}


@router.delete("/suppressions/{suppression_id}")
def deactivate_suppression(suppression_id: str, actor=Depends(WORKFLOW_WRITERS)):
    s = db.get_suppression(suppression_id)
    if not s:
        raise HTTPException(404, "Suppression not found.")
    require_project(actor, s["project_id"])
    db.update_suppression(suppression_id, active=0)
    db.log_activity(actor_name(actor), "DEACTIVATE_SUPPRESSION", suppression_id, organization_id=db.project_organization(s["project_id"]))
    return {"status": "deactivated", "note": "Future audits will report matching findings as open again; past audits are unchanged."}


# =================================================================== vulnerability intelligence
@router.get("/intel/keys")
def list_keys(user=Depends(ANY_ROLE)):
    return {"keys": [{k: v for k, v in key.items()} for key in db.trusted_keys()]}


@router.post("/intel/keys")
def add_key(payload: dict = Body(...), actor=Depends(ADMIN)):
    name = str(payload.get("name", "")).strip()[:80]
    try:
        _, kid = intel.parse_public_key(str(payload.get("public_key", "")))
    except intel.BundleError as exc:
        raise HTTPException(422, str(exc))
    if not name:
        raise HTTPException(422, "Give the key a name.")
    db.add_trusted_key(kid, name, str(payload["public_key"]).strip(), actor_name(actor))
    db.log_activity(actor_name(actor), "TRUST_INTEL_KEY", kid, name)
    return {"key_id": kid, "name": name}


@router.delete("/intel/keys/{key_id}")
def remove_key(key_id: str, actor=Depends(ADMIN)):
    if not db.remove_trusted_key(key_id):
        raise HTTPException(404, "Key not found.")
    db.log_activity(actor_name(actor), "UNTRUST_INTEL_KEY", key_id)
    return {"status": "removed"}


@router.get("/intel/bundles")
def list_bundles(user=Depends(ANY_ROLE)):
    scope = org_scope(user)
    orgs = [o["organization_id"] for o in db.list_organizations() if scope is None or o["organization_id"] in scope]
    return {"bundles": db.list_bundles(), "active": {o: db.get_setting(o, "active_bundle") for o in orgs}}


@router.post("/intel/bundles")
async def import_bundle(file: UploadFile = File(...), activate: bool = Form(True), actor=Depends(ADMIN)):
    data = await _read(file, MAX_UPLOAD)
    trusted = {k["key_id"]: k["public_key"] for k in db.trusted_keys()}
    if not trusted:
        raise HTTPException(422, "Add the bundle signer's public key under trusted keys first.")
    try:
        verified = await run_in_threadpool(intel.verify_bundle, data, trusted)
    except intel.BundleError as exc:
        db.log_activity(actor_name(actor), "INTEL_IMPORT_REJECTED", file.filename or "bundle", str(exc)[:300])
        raise HTTPException(422, f"Bundle rejected: {exc}")
    if db.bundle_exists_sha(verified.sha256):
        raise HTTPException(409, "This bundle has already been imported.")
    bundle_id = "IB-" + verified.sha256[:12].upper()
    records = [(r["id"], a["os_family"], r) for r in verified.records for a in r["affected"]]
    unique = {(vid, fam): rec for vid, fam, rec in records}
    db.store_bundle({"bundle_id": bundle_id, "bundle_version": str(verified.manifest.get("bundle_version", ""))[:40],
                     "created_at_source": str(verified.manifest.get("created_at", ""))[:40], "imported_by": actor_name(actor),
                     "sha256": verified.sha256, "signer_key_id": verified.signer_key_id,
                     "manifest": {**{k: verified.manifest.get(k) for k in ("bundle_version", "created_at", "builder", "records", "sources")},
                                  "lifecycle": intel.validate_lifecycle(verified.manifest.get("lifecycle"))}},
                    [(vid, fam, rec) for (vid, fam), rec in unique.items()])
    if activate:
        for o in db.list_organizations():
            db.put_setting(o["organization_id"], "active_bundle", bundle_id)
    db.log_activity(actor_name(actor), "INTEL_IMPORT", bundle_id, f"{len(verified.records)} records, signer {verified.signer_key_id}")
    return {"bundle_id": bundle_id, "records": len(verified.records), "activated": activate}


@router.put("/intel/active")
def set_active_bundle(payload: dict = Body(...), actor=Depends(ADMIN)):
    bundle_id = payload.get("bundle_id")
    if bundle_id and not db.get_bundle(bundle_id):
        raise HTTPException(404, "Bundle not found.")
    orgs = [payload["organization_id"]] if payload.get("organization_id") else [o["organization_id"] for o in db.list_organizations()]
    for o in orgs:
        db.put_setting(o, "active_bundle", bundle_id or None)
    db.log_activity(actor_name(actor), "INTEL_ACTIVATE", bundle_id or "(none)")
    return {"status": "updated", "bundle_id": bundle_id, "organizations": orgs}


@router.post("/audits/{audit_id}/vulnerabilities/rematch")
def rematch(audit_id: str, actor=Depends(AUDIT_WRITERS)):
    load_audit(audit_id, actor)
    org = _org_of_audit(audit_id)
    bundle = audit_service.active_bundle(org)
    if not bundle:
        raise HTTPException(422, "No active vulnerability bundle. Import one under Vulnerabilities.")

    def mutate(result_json):
        audit = ensure_ids(AuditResult.model_validate_json(result_json))
        notes = []
        for i, d in enumerate(audit.files):
            lines = snapshots.load(audit_id, i)
            note = audit_service.match_vulnerabilities(d, "\n".join(lines or []), bundle)
            if lines is None and d.vulnerabilities:
                note = "No snapshot stored; feature prerequisites could not be checked."
                for v in d.vulnerabilities:
                    if v["status"] == "affected":
                        v["status"], v["status_label"] = "manual_review", intel.STATUS_LABELS["manual_review"]
            if note:
                notes.append(f"{d.hostname or d.filename}: {note}")
            audit_service.apply_priority(d)
        audit.vulnerability_summary = audit_service.vulnerability_summary(audit, bundle, notes)
        audit.intel_bundle = {"bundle_id": bundle["bundle_id"], "bundle_version": bundle["bundle_version"]}
        audit_service.rescore(audit)          # lifecycle findings (GEN-004/005) may have changed
        return audit
    audit = db.mutate_audit(audit_id, mutate)
    db.log_activity(actor_name(actor), "VULN_REMATCH", audit_id, bundle["bundle_id"], organization_id=org)
    return audit.vulnerability_summary


@router.patch("/audits/{audit_id}/vulnerabilities/{match_id}")
def update_vulnerability(audit_id: str, match_id: str, payload: dict = Body(...), actor=Depends(WORKFLOW_WRITERS)):
    require_audit(actor, audit_id)
    if set(payload) - {"workflow_status", "analyst_note"} or (payload.get("workflow_status") and payload["workflow_status"] not in VULN_WORKFLOW):
        raise HTTPException(422, "Allowed: workflow_status (" + ", ".join(sorted(VULN_WORKFLOW)) + ") and analyst_note.")
    found = {}

    def mutate(result_json):
        audit = ensure_ids(AuditResult.model_validate_json(result_json))
        for d in audit.files:
            for v in d.vulnerabilities:
                if v["match_id"] == match_id:
                    if payload.get("workflow_status"):
                        v["workflow_status"] = payload["workflow_status"]
                    if "analyst_note" in payload:
                        v["analyst_note"] = str(payload["analyst_note"])[:2000]
                    found["v"] = v
        if not found:
            raise HTTPException(404, "Vulnerability match not found.")
        return audit
    db.mutate_audit(audit_id, mutate)
    return found["v"]


# =================================================================== STIG
@router.get("/stig")
def list_stigs(user=Depends(ANY_ROLE)):
    return {"benchmarks": db.list_benchmarks()}


# --------------------------------------------------------------------------- CIS Benchmarks
@router.get("/cis")
def cis_benchmarks(user=Depends(ANY_ROLE)):
    from . import cis
    imports = db.cis_imports()
    return {"attribution": cis.ATTRIBUTION,
            "benchmarks": [{"key": b.key, "name": b.name, "version": b.version, "vendor": b.vendor, "recommendations": len(b.recommendations),
                            "titles_imported": b.key in imports, "import": imports.get(b.key)} for b in cis.registry().values()]}


@router.post("/cis/import")
async def cis_import(file: UploadFile = File(...), actor=Depends(AUDIT_WRITERS)):
    from . import cis
    data = await _read(file, 40 * 1024 * 1024)
    if not data.startswith(b"%PDF"):
        raise HTTPException(422, "Upload the CIS Benchmark PDF.")
    try:
        key, version, titles = await run_in_threadpool(cis.titles_from_pdf, data)
    except Exception:  # noqa: BLE001
        raise HTTPException(422, "The PDF could not be read.")
    if not key:
        supported = ", ".join(f"{b.name} v{b.version}" for b in cis.registry().values())
        raise HTTPException(422, f"Not a supported CIS Benchmark release (found version {version or 'unknown'}, "
                                 f"{len(titles)} recommendations). Supported: {supported}.")
    db.store_cis_titles(key, version, titles, Path(file.filename or "benchmark.pdf").name, hashlib.sha256(data).hexdigest(), actor_name(actor))
    db.log_event(actor_name(actor), "cis.import", key, f"{len(titles)} titles")
    b = cis.registry()[key]
    return {"key": key, "name": b.name, "version": version, "titles": len(titles)}


@router.delete("/cis/{key}/titles")
def cis_delete_titles(key: str, actor=Depends(ADMIN)):
    db.delete_cis_titles(key)
    db.log_event(actor_name(actor), "cis.delete_titles", key)
    return {"deleted": key}


def _cis_devices(audit: AuditResult) -> list[dict]:
    out = []
    for d in audit.files:
        if not d.cis or not d.cis.get("results"):
            continue
        titles = db.cis_titles(d.cis["benchmark"])
        out.append({"filename": d.filename, "hostname": d.hostname, "vendor": d.vendor, **{k: v for k, v in d.cis.items() if k != "results"},
                    "titles_imported": bool(titles), "results": [{**r, "title": titles.get(r["id"], "")} for r in d.cis["results"]]})
    return out


@router.get("/audits/{audit_id}/cis")
def audit_cis(audit_id: str, user=Depends(ANY_ROLE)):
    from . import cis
    return {"attribution": cis.ATTRIBUTION, "devices": _cis_devices(load_audit(audit_id, user))}


@router.get("/audits/{audit_id}/cis.csv")
def audit_cis_csv(audit_id: str, user=Depends(ANY_ROLE)):
    rows = [["Device", "File", "Benchmark", "Version", "Recommendation", "Level", "CIS assessment", "Title", "Result", "Reason", "Evidence"]]
    status = {"PASS": "Pass", "FAIL": "Fail", "NOT_APPLICABLE": "Not applicable", "MANUAL": "Manual review"}
    for d in _cis_devices(load_audit(audit_id, user)):
        for r in d["results"]:
            rows.append([d["hostname"] or "", d["filename"], d["name"], d["version"], r["id"], f"Level {r['level']}", r["assessment"], r["title"],
                         status.get(r["status"], r["status"]), r["reason"], " | ".join(r["evidence"])])
    buf = io.StringIO()
    csv.writer(buf).writerows([[_cell(v) for v in row] for row in rows])
    return _download(buf.getvalue().encode("utf-8-sig"), "text/csv", f"netaudit-{audit_id[:8]}-cis.csv")


@router.post("/stig")
async def import_stig(file: UploadFile = File(...), actor=Depends(AUDIT_WRITERS)):
    data = await _read(file, stig.MAX_IMPORT_BYTES)
    try:
        bench, controls = await run_in_threadpool(stig.parse_xccdf, data)
    except stig.StigError as exc:
        raise HTTPException(422, str(exc))
    if db.find_benchmark(bench["framework"], bench["title"], bench["version"] + (" " + bench["release_info"] if bench["release_info"] else "")):
        raise HTTPException(409, "This STIG release is already imported.")
    bench["version"] = bench["version"] + (" " + bench["release_info"] if bench["release_info"] else "")
    bench["imported_by"] = actor_name(actor)
    previous = [b for b in db.list_benchmarks() if b["title"] == bench["title"]]
    if previous:   # carry bindings forward from the latest earlier release of the same STIG, matched by STIG ID
        old = {c["stig_id"]: c["bindings"] for c in db.benchmark_controls(previous[0]["benchmark_id"])}
        for c in controls:
            c["bindings"] = old.get(c["stig_id"], [])
    from .stig_checks import DEFAULT_BINDINGS
    for c in controls:
        if not c.get("bindings") and c["stig_id"] in DEFAULT_BINDINGS:
            c["bindings"] = list(DEFAULT_BINDINGS[c["stig_id"]])
    db.store_benchmark(bench, controls)
    db.log_activity(actor_name(actor), "IMPORT_STIG", bench["benchmark_id"], f"{bench['title']} {bench['version']}")
    from .stig_checks import CHECKS
    return {**bench, "controls": len(controls), "bindings_carried": sum(1 for c in controls if c.get("bindings")),
            "built_in_checks": sum(1 for c in controls if c["stig_id"] in CHECKS)}


@router.delete("/stig/{benchmark_id}")
def delete_stig(benchmark_id: str, actor=Depends(ADMIN)):
    if not db.delete_benchmark(benchmark_id):
        raise HTTPException(404, "Benchmark not found.")
    db.log_activity(actor_name(actor), "DELETE_STIG", benchmark_id)
    return {"status": "deleted"}


@router.get("/stig/{benchmark_id}/controls")
def stig_controls(benchmark_id: str, user=Depends(ANY_ROLE)):
    bench = db.get_benchmark(benchmark_id)
    if not bench:
        raise HTTPException(404, "Benchmark not found.")
    return {"benchmark": bench, "controls": db.benchmark_controls(benchmark_id), "rules": sorted(BUILTIN_RULES)}


@router.put("/stig/{benchmark_id}/controls/{control_id}/bindings")
def bind_controls(benchmark_id: str, control_id: str, payload: dict = Body(...), actor=Depends(AUDIT_WRITERS)):
    rule_ids = payload.get("rule_ids", [])
    if not isinstance(rule_ids, list) or any(r not in BUILTIN_RULES for r in rule_ids) or len(rule_ids) > 20:
        raise HTTPException(422, "rule_ids must be a list of NetAudit rule IDs.")
    if not db.set_bindings(benchmark_id, control_id, rule_ids):
        raise HTTPException(404, "Control not found.")
    db.log_activity(actor_name(actor), "BIND_STIG_CONTROL", f"{benchmark_id}/{control_id}", ",".join(rule_ids))
    return {"control_id": control_id, "bindings": sorted(set(rule_ids))}


def _stig_results(audit_id: str, benchmark_id: str, user) -> tuple[dict, list[dict]]:
    audit = load_audit(audit_id, user)
    bench = db.get_benchmark(benchmark_id)
    if not bench:
        raise HTTPException(404, "Benchmark not found.")
    controls = db.benchmark_controls(benchmark_id)
    reviews = db.reviews_for(audit_id, benchmark_id)
    devices = []
    for d in audit.files:
        results = stig.evaluate(bench, controls, d.model_dump(), reviews)
        devices.append({"filename": d.filename, "device": d.hostname or d.filename, "vendor": d.vendor,
                        "summary": stig.summary(results), "results": results})
    return bench, devices


@router.get("/audits/{audit_id}/stig/{benchmark_id}")
def stig_checklist(audit_id: str, benchmark_id: str, user=Depends(ANY_ROLE)):
    bench, devices = _stig_results(audit_id, benchmark_id, user)
    return {"benchmark": bench, "devices": devices}


@router.get("/audits/{audit_id}/stig/{benchmark_id}/export.csv")
def stig_export(audit_id: str, benchmark_id: str, user=Depends(ANY_ROLE)):
    bench, devices = _stig_results(audit_id, benchmark_id, user)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Device", "Vuln ID", "STIG ID", "Rule ID", "Severity", "Status", "Basis", "Title", "Finding details", "NetAudit checks", "Reviewer"])
    for d in devices:
        for r in d["results"]:
            w.writerow([_cell(d["device"]), r["group_id"], r["stig_id"], r["control_id"], r["category"], r["status"], r["basis"],
                        _cell(r["title"]), _cell(r["reason"]), " ".join(r["bindings"]), r["reviewer"]])
    return _download(buf.getvalue(), "text/csv", f"stig-checklist-{audit_id[:8]}.csv")


@router.get("/audits/{audit_id}/stig/{benchmark_id}/checklist/{filename}")
def stig_ckl(audit_id: str, benchmark_id: str, filename: str, user=Depends(ANY_ROLE)):
    """STIG Viewer checklist (.ckl) for one device."""
    audit = load_audit(audit_id, user)
    _, device = _device(audit, filename)
    bench, devices = _stig_results(audit_id, benchmark_id, user)
    results = next(d["results"] for d in devices if d["filename"] == filename)
    body = stig.to_ckl(bench, db.benchmark_controls(benchmark_id), device.model_dump(), results, __version__)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", device.hostname or device.filename)
    return _download(body, "application/xml", f"{safe}.ckl")


@router.put("/audits/{audit_id}/stig/{benchmark_id}/reviews")
def stig_review(audit_id: str, benchmark_id: str, payload: dict = Body(...), actor=Depends(REVIEWERS)):
    audit = load_audit(audit_id, actor)
    _device(audit, str(payload.get("filename", "")))
    result = payload.get("result")
    justification = str(payload.get("justification", "")).strip()
    if result not in ("PASS", "FAIL", "NOT_APPLICABLE") or not justification or len(justification) > 3000:
        raise HTTPException(422, "Provide result (PASS, FAIL or NOT_APPLICABLE) and a justification (max 3000).")
    if not any(c["control_id"] == payload.get("control_id") for c in db.benchmark_controls(benchmark_id)):
        raise HTTPException(404, "Control not found.")
    review = db.put_review({"audit_id": audit_id, "filename": payload["filename"], "benchmark_id": benchmark_id,
                            "control_id": payload["control_id"], "result": result, "justification": justification,
                            "evidence_id": str(payload.get("evidence_id", ""))[:80], "reviewer": actor_name(actor)})
    db.log_activity(actor_name(actor), "STIG_REVIEW", f"{audit_id}/{payload['control_id']}", result, organization_id=_org_of_audit(audit_id))
    return review


@router.delete("/audits/{audit_id}/stig/{benchmark_id}/reviews")
def stig_review_delete(audit_id: str, benchmark_id: str, filename: str, control_id: str, actor=Depends(REVIEWERS)):
    load_audit(audit_id, actor)
    if not db.delete_review(audit_id, filename, benchmark_id, control_id):
        raise HTTPException(404, "Review not found.")
    db.log_activity(actor_name(actor), "STIG_REVIEW_REMOVED", f"{audit_id}/{control_id}", organization_id=_org_of_audit(audit_id))
    return {"status": "removed"}


# =================================================================== MFA
@router.post("/auth/mfa/setup")
def mfa_setup(user=Depends(ANY_ROLE)):
    if user.get("sub") == "local-mode":
        raise HTTPException(400, "Two-factor sign-in needs sign-in to be enabled.")
    if db.mfa_state(user["username"]).get("mfa_enabled"):
        raise HTTPException(409, "Two-factor sign-in is already on. Turn it off first to set up a new authenticator.")
    secret = mfa.new_secret()
    db.set_mfa(user["username"], mfa_secret=mfa.encrypt_secret(secret), mfa_enabled=0, mfa_last_step=0)
    uri = mfa.provisioning_uri(secret, user["username"])
    return {"secret": secret, "otpauth_uri": uri, "qr_svg": mfa.qr_svg(uri)}


@router.post("/auth/mfa/enable")
def mfa_enable(payload: dict = Body(...), user=Depends(ANY_ROLE)):
    state = db.mfa_state(user["username"])
    if not state.get("mfa_secret") or state.get("mfa_enabled"):
        raise HTTPException(409, "Start the set-up first.")
    step = mfa.verify(mfa.decrypt_secret(state["mfa_secret"]), str(payload.get("code", "")), 0)
    if step is None:
        raise HTTPException(422, "That code is not valid. Check the time on your phone and try the current code.")
    codes, hashed = mfa.new_recovery_codes()
    db.set_mfa(user["username"], mfa_enabled=1, mfa_last_step=step, recovery_codes_json=hashed)
    db.log_activity(user["username"], "MFA_ENABLED", "account")
    return {"enabled": True, "recovery_codes": codes}


@router.post("/auth/mfa/disable")
def mfa_disable(payload: dict = Body(...), user=Depends(ANY_ROLE)):
    stored = db.get_user(user["username"])
    if not stored or not verify_password(str(payload.get("password", "")), stored["salt"], stored["password_hash"]):
        raise HTTPException(403, "Password is incorrect.")
    db.set_mfa(user["username"], mfa_enabled=0, mfa_secret="", recovery_codes_json="[]", mfa_last_step=0)
    db.log_activity(user["username"], "MFA_DISABLED", "account")
    return {"enabled": False}


@router.get("/auth/mfa")
def mfa_status(user=Depends(ANY_ROLE)):
    state = db.mfa_state(user["username"]) if user.get("sub") != "local-mode" else {}
    return {"enabled": bool(state.get("mfa_enabled")), "recovery_codes_left": len(json.loads(state.get("recovery_codes_json") or "[]"))}


@router.post("/users/{username}/mfa/reset")
def mfa_reset(username: str, actor=Depends(ADMIN)):
    if not db.get_user(username):
        raise HTTPException(404, "User not found.")
    db.set_mfa(username, mfa_enabled=0, mfa_secret="", recovery_codes_json="[]", mfa_last_step=0)
    db.revoke_sessions(username)
    db.log_activity(actor_name(actor), "MFA_RESET", username)
    return {"status": "reset"}


# =================================================================== governance and operations
@router.get("/activity/verify")
def verify_activity(actor=Depends(ADMIN)):
    return db.verify_activity_chain()


ORG_SETTINGS = {"snapshot_policy": {"redacted", "evidence_only"}, "require_suppression_approval": {True, False}}


@router.get("/organizations/{organization_id}/settings")
def get_org_settings(organization_id: str, user=Depends(ANY_ROLE)):
    scope = org_scope(user)
    if not db.get_organization(organization_id) or (scope is not None and organization_id not in scope):
        raise HTTPException(404, "Organization not found.")
    return {"snapshot_policy": db.get_setting(organization_id, "snapshot_policy", "redacted"),
            "require_suppression_approval": bool(db.get_setting(organization_id, "require_suppression_approval", False)),
            "active_bundle": db.get_setting(organization_id, "active_bundle")}


@router.put("/organizations/{organization_id}/settings")
def put_org_settings(organization_id: str, payload: dict = Body(...), actor=Depends(ADMIN)):
    if not db.get_organization(organization_id):
        raise HTTPException(404, "Organization not found.")
    for key, value in payload.items():
        if key not in ORG_SETTINGS or value not in ORG_SETTINGS[key]:
            raise HTTPException(422, f"Invalid setting {key}.")
        db.put_setting(organization_id, key, value)
    db.log_activity(actor_name(actor), "UPDATE_ORG_SETTINGS", organization_id, json.dumps(payload), organization_id=organization_id)
    return get_org_settings(organization_id, actor)


@router.get("/admin/backup")
def download_backup(actor=Depends(ADMIN)):
    """ZIP of a consistent database copy, evidence files and encrypted snapshots. The data key is NOT included."""
    buf = io.BytesIO()
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "netaudit.db"
        src = sqlite3.connect(db.path)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        import hashlib
        manifest = {"tool_version": __version__, "created_at": datetime.now(timezone.utc).isoformat(), "files": {},
                    "schema_version": db.schema_version(),
                    "note": "The data key is not included. Back it up separately from: " + snapshots.key_location()}
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(copy, "netaudit.db")
            manifest["files"]["netaudit.db"] = hashlib.sha256(copy.read_bytes()).hexdigest()
            evidence_dir = Path(snapshots.directory()).parent / "evidence"
            for base, prefix in ((evidence_dir, "evidence"), (snapshots.directory(), "snapshots")):
                if base.exists():
                    for f in sorted(base.rglob("*")):
                        if f.is_file():
                            name = f"{prefix}/{f.relative_to(base).as_posix()}"
                            z.write(f, name)
                            manifest["files"][name] = hashlib.sha256(f.read_bytes()).hexdigest()
            z.writestr("manifest.json", json.dumps(manifest, indent=2))
    db.log_activity(actor_name(actor), "BACKUP_DOWNLOADED", "database")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    return _download(buf.getvalue(), "application/zip", f"netaudit-backup-{stamp}.zip")


@router.get("/rules")
def rule_catalog(user=Depends(ANY_ROLE)):
    from .assessment import FAMILY_RULES
    from .remediation import TEMPLATES
    from .coverage import CATALOGS, catalog_for
    from .packs import packs, rule_for
    for vendor in packs():
        catalog_for(vendor)
    titles = {}
    for catalog in CATALOGS.values():
        for c in catalog:
            if c[3] and c[3] not in titles:
                titles[c[3]] = {"control": c[0], "domain": c[1], "title": c[2], "implementation": c[4]}
    family = {r: f for f, rs in FAMILY_RULES.items() for r in rs}
    return {"rules": [{"rule_id": r, "version": 1, "lifecycle": "stable", "family": family.get(r, ""),
                       "remediation_template": r in TEMPLATES or bool(getattr(rule_for(r)[1], "fix", None)),
                       **titles.get(r, {"title": ""})} for r in sorted(BUILTIN_RULES)]}
