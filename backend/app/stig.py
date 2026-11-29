"""DISA STIG import (XCCDF) and checklist evaluation.

NetAudit ships no STIG content. The analyst imports the STIG (DISA ZIP / XCCDF, or a SCAP 1.2-1.4 data stream such
as the NIWC Atlantic SCC benchmarks). Each rule is then decided by, in order: a reviewer's manual result; NetAudit
checks bound to it; the built-in check for its STIG ID (app/stig_checks.py, Cisco CISC-ND-* and CISC-RT-*);
otherwise it stays Not Reviewed.

Evaluation of a bound STIG rule from NetAudit rule outcomes (first match wins):
    ERROR -> Not Reviewed (error) · FAIL -> Open · NOT_ASSESSED -> Not Reviewed · MANUAL_REVIEW -> Not Reviewed
    all NOT_APPLICABLE -> Not Applicable · otherwise (PASS, or PASS with NOT_APPLICABLE) -> Not a Finding
"""
from __future__ import annotations

import hashlib
import io
import re
import uuid
import zipfile

from defusedxml import ElementTree as SafeET

from .parser import CISCO_IOS, FORTIGATE

MAX_IMPORT_BYTES = 50 * 1024 * 1024
STATUS = {"PASS": "Not a Finding", "FAIL": "Open", "NOT_APPLICABLE": "Not Applicable",
          "MANUAL_REVIEW": "Not Reviewed", "NOT_ASSESSED": "Not Reviewed", "ERROR": "Not Reviewed"}
SEVERITY_CAT = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}


class StigError(ValueError):
    pass


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(el, name):
    return next((c for c in el if _local(c.tag) == name), None)


def _text(el) -> str:
    return "".join(el.itertext()).strip() if el is not None else ""


def _find_xccdf(data: bytes, depth: int = 0) -> bytes:
    if data[:2] != b"PK":
        return data
    if depth > 2:
        raise StigError("Nested archive too deep.")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        xml = [n for n in names if re.search(r"xccdf\.xml$", n, re.I)] or \
              [n for n in names if re.search(r"(?:benchmark|stig|scap)[^/]*\.xml$", n, re.I)]
        if xml:
            info = z.getinfo(xml[0])
            if info.file_size > MAX_IMPORT_BYTES:
                raise StigError("XCCDF file is too large.")
            return z.read(xml[0])
        for n in names:
            if n.lower().endswith(".zip"):
                inner = z.read(n)
                try:
                    return _find_xccdf(inner, depth + 1)
                except StigError:
                    continue
    raise StigError("No *xccdf.xml file found in the archive.")


def parse_xccdf(data: bytes) -> tuple[dict, list[dict]]:
    if len(data) > MAX_IMPORT_BYTES:
        raise StigError("File is larger than 50 MB.")
    raw = _find_xccdf(data)
    try:
        root = SafeET.fromstring(raw)
    except Exception as exc:  # noqa: BLE001 - defusedxml raises on entities/DTDs as well as syntax errors
        raise StigError(f"Not a valid XCCDF document: {type(exc).__name__}.") from exc
    if _local(root.tag) == "data-stream-collection":     # SCAP 1.2-1.4 source data stream (e.g. SCC / NIWC content)
        root = next((el for el in root.iter() if _local(el.tag) == "Benchmark"), None)
        if root is None:
            raise StigError("The SCAP data stream contains no XCCDF Benchmark.")
    if _local(root.tag) != "Benchmark":
        raise StigError("The XML root is not an XCCDF Benchmark.")
    title = _text(_child(root, "title"))
    version = _text(_child(root, "version"))
    release = ""
    for pt in root:
        if _local(pt.tag) == "plain-text" and str(pt.get("id", "")).endswith("release-info"):
            release = _text(pt)
    controls = []
    for group in root.iter():
        if _local(group.tag) != "Group":
            continue
        rule = _child(group, "Rule")
        if rule is None:
            continue
        desc = _text(_child(rule, "description"))
        m = re.search(r"<VulnDiscussion>(.*?)</VulnDiscussion>", desc, re.S)
        checks = [c for c in rule if _local(c.tag) == "check"]
        check = next((c for c in checks if _child(c, "check-content") is not None), checks[0] if checks else None)
        rid, gid = rule.get("id", ""), group.get("id", "")
        rm, gm = re.search(r"SV-\d+r\d+_rule", rid), re.search(r"V-\d+$", gid)     # XCCDF 1.2 ids carry a namespace prefix
        controls.append({
            "control_id": rm.group(0) if rm else rid, "group_id": gm.group(0) if gm else gid,
            "stig_id": _text(_child(rule, "version")), "title": _text(_child(rule, "title")),
            "severity": (rule.get("severity") or "medium").lower(),
            "description": (m.group(1) if m else desc).strip()[:6000],
            "check_text": _text(_child(check, "check-content")) if check is not None else "",
            "fix_text": _text(_child(rule, "fixtext"))[:6000],
            "cci": [_text(i) for i in rule if _local(i.tag) == "ident" and "cci" in (i.get("system") or "").lower()],
        })
    if not controls:
        raise StigError("The benchmark contains no rules.")
    bench = {"benchmark_id": str(uuid.uuid4()), "framework": "DISA STIG", "title": title or "Untitled STIG",
             "version": version or "unknown", "release_info": release, "platform": platform_of(title),
             "source_sha256": hashlib.sha256(raw).hexdigest()}
    return bench, controls


def platform_of(title: str) -> str:
    t = (title or "").lower()
    if "fortigate" in t or "fortinet" in t:
        return FORTIGATE
    if "cisco" in t and not any(x in t for x in ("asa", "nx-os", "nxos", "ise", "wlc")):
        return CISCO_IOS
    return ""


def evaluate(benchmark: dict, controls: list[dict], device: dict, reviews: dict[tuple, dict]) -> list[dict]:
    outcomes = {r["rule_id"]: r["outcome"] for r in device.get("rule_results", [])}
    builtin = device.get("stig_checks") or {}
    applies = not benchmark.get("platform") or benchmark["platform"] == device.get("vendor")
    out = []
    for c in controls:
        review = reviews.get((device["filename"], c["control_id"]))
        bound = [r for r in c.get("bindings", []) if r]
        if not applies:
            result, basis, reason = "NOT_APPLICABLE", "automated", f"Benchmark is for {benchmark['platform']}; device is {device.get('vendor')}."
        elif review:
            result, basis, reason = review["result"], "manual", review["justification"]
        elif bound:
            got = [outcomes.get(r, "NOT_ASSESSED") for r in bound]
            if "ERROR" in got:
                result, reason = "ERROR", "A bound check could not complete."
            elif "FAIL" in got:
                result, reason = "FAIL", "Bound check failed: " + ", ".join(r for r, o in zip(bound, got) if o == "FAIL")
            elif "NOT_ASSESSED" in got:
                result, reason = "NOT_ASSESSED", "A bound check was not assessed (disabled or not available for this platform)."
            elif "MANUAL_REVIEW" in got:
                result, reason = "MANUAL_REVIEW", "A bound check needs manual review."
            elif all(o == "NOT_APPLICABLE" for o in got):
                result, reason = "NOT_APPLICABLE", "The configuration feature checked is not present."
            else:
                result, reason = "PASS", "All bound checks passed: " + ", ".join(bound)
            basis = "automated"
        elif c["stig_id"] in builtin:
            result, basis = builtin[c["stig_id"]]["result"], "automated"
            reason = "Built-in STIG check: " + builtin[c["stig_id"]]["reason"]
        else:
            result, basis, reason = "MANUAL_REVIEW", "none", "No NetAudit check covers this STIG rule; review it manually."
        out.append({"control_id": c["control_id"], "group_id": c["group_id"], "stig_id": c["stig_id"], "title": c["title"],
                    "severity": c["severity"], "category": SEVERITY_CAT.get(c["severity"], c["severity"]),
                    "result": result, "status": STATUS[result], "basis": basis, "reason": reason, "bindings": bound,
                    "reviewer": review["reviewer"] if review else "", "reviewed_at": review["reviewed_at"] if review else ""})
    return out


def summary(results: list[dict]) -> dict:
    s = {"Open": 0, "Not a Finding": 0, "Not Applicable": 0, "Not Reviewed": 0}
    by_cat: dict[str, int] = {}
    for r in results:
        s[r["status"]] += 1
        if r["status"] == "Open":
            by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
    return {**s, "open_by_category": by_cat, "total": len(results),
            "automated": sum(1 for r in results if r["basis"] == "automated"),
            "manual": sum(1 for r in results if r["basis"] == "manual")}


CKL_STATUS = {"Open": "Open", "Not a Finding": "NotAFinding", "Not Applicable": "Not_Applicable", "Not Reviewed": "Not_Reviewed"}


def to_ckl(benchmark: dict, controls: list[dict], device: dict, results: list[dict], tool_version: str) -> str:
    """DISA STIG Viewer checklist (.ckl, STIG Viewer 2 format) for one device."""
    from xml.sax.saxutils import escape as x
    by_id = {c["control_id"]: c for c in controls}
    facts = device.get("device_facts") or {}

    def data(attr, value):
        return f"<STIG_DATA><VULN_ATTRIBUTE>{attr}</VULN_ATTRIBUTE><ATTRIBUTE_DATA>{x(str(value or ''))}</ATTRIBUTE_DATA></STIG_DATA>"
    vulns = []
    for r in results:
        c = by_id.get(r["control_id"], {})
        details = r["reason"] + (f" (NetAudit checks: {', '.join(r['bindings'])})" if r["bindings"] else "")
        comment = f"Result basis: {r['basis']}" + (f"; reviewed by {r['reviewer']} on {r['reviewed_at'][:10]}" if r.get("reviewer") else "")
        vulns.append("<VULN>" + data("Vuln_Num", r["group_id"]) + data("Severity", r["severity"]) + data("Group_Title", c.get("group_title") or r["group_id"])
                     + data("Rule_ID", r["control_id"]) + data("Rule_Ver", r["stig_id"]) + data("Rule_Title", r["title"])
                     + data("Vuln_Discuss", c.get("description", "")) + data("Check_Content", c.get("check_text", ""))
                     + data("Fix_Text", c.get("fix_text", "")) + "".join(data("CCI_REF", cci) for cci in c.get("cci", []))
                     + data("STIGRef", f"{benchmark['title']} :: {benchmark['version']}")
                     + f"<STATUS>{CKL_STATUS[r['status']]}</STATUS><FINDING_DETAILS>{x(details)}</FINDING_DETAILS>"
                     + f"<COMMENTS>{x(comment)}</COMMENTS><SEVERITY_OVERRIDE></SEVERITY_OVERRIDE><SEVERITY_JUSTIFICATION></SEVERITY_JUSTIFICATION></VULN>")
    info = "".join(f"<SI_DATA><SID_NAME>{k}</SID_NAME><SID_DATA>{x(str(v))}</SID_DATA></SI_DATA>" for k, v in (
        ("version", benchmark["version"].split(" ")[0]), ("classification", "UNCLASSIFIED"), ("stigid", benchmark["title"]),
        ("releaseinfo", benchmark.get("release_info", "")), ("title", benchmark["title"])))
    host = device.get("hostname") or device.get("filename")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f"<!-- Generated by NetAudit Pro {x(tool_version)}; review before submission -->\n"
            "<CHECKLIST><ASSET><ROLE>None</ROLE><ASSET_TYPE>Computing</ASSET_TYPE>"
            f"<HOST_NAME>{x(str(host))}</HOST_NAME><HOST_IP></HOST_IP><HOST_MAC></HOST_MAC><HOST_FQDN></HOST_FQDN>"
            f"<TARGET_COMMENT>{x(str(facts.get('model') or ''))} {x(str(facts.get('os_build') or facts.get('os_version') or ''))}</TARGET_COMMENT>"
            "<TECH_AREA>Network Infrastructure Policy</TECH_AREA><TARGET_KEY></TARGET_KEY><WEB_OR_DATABASE>false</WEB_OR_DATABASE>"
            "<WEB_DB_SITE></WEB_DB_SITE><WEB_DB_INSTANCE></WEB_DB_INSTANCE></ASSET>"
            f"<STIGS><iSTIG><STIG_INFO>{info}</STIG_INFO>{''.join(vulns)}</iSTIG></STIGS></CHECKLIST>\n")
