"""NetAudit 2.0: engine outcomes and evidence lines, isolation, suppressions, re-test delta, intelligence,
STIG checklists, MFA, tamper-evident activity log, snapshots and the v1.7.1 database upgrade."""
import base64
import io
import json
import os
import shutil
import sqlite3
import time
import zipfile
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import assessment, intel, mfa
from app.auth import LOGIN_THROTTLE, hash_password
from app.database import Database, db
from app.main import app
from app.parser import parse_config
from app.rules import audit_config

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / "fixtures" / "lab_edge_iosxe176.txt"
FORTI = ROOT / "samples" / "fortigate-sample.conf"
SECRET = "s" * 48
PW = {"adminA": "Admin-Password-123", "auditA": "Auditor-Password-123", "revA": "Reviewer-Password-123",
      "auditB": "Auditor-Password-456", "viewA": "Viewer-Password-123"}
ROLE = {"adminA": "Admin", "auditA": "Auditor", "revA": "Reviewer", "auditB": "Auditor", "viewA": "Viewer"}
WEB_CFG = """hostname WEB1
version 17.6
ip http server
line vty 0 4
 transport input telnet
"""


def _key(findings):
    return sorted((f.rule_id, f.section, tuple(f.evidence), f.severity) for f in findings)


# ------------------------------------------------------------------ engine
@pytest.mark.parametrize("path", [FIXTURE, FORTI, ROOT / "samples" / "cisco-ios-sample.cfg"])
def test_rule_runner_is_identical_to_v1(path):
    cfg = parse_config(path.read_text(), path.name)
    assert _key(assessment.run_rules(cfg).findings) == _key(audit_config(cfg))


def test_every_platform_rule_has_exactly_one_outcome():
    cfg = parse_config(FIXTURE.read_text(), "r.txt")
    run = assessment.run_rules(cfg)
    results = assessment.rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True)
    ids = [r["rule_id"] for r in results]
    assert sorted(ids) == assessment.platform_rules(cfg.vendor) and len(ids) == len(set(ids)) == 87
    fired = {f.rule_id for f in run.findings}
    for r in results:
        assert (r["outcome"] == "FAIL") == (r["rule_id"] in fired)
        assert r["outcome"] in assessment.OUTCOMES and r["reason"]


def test_family_rule_ids_match_module_sources():
    src = {fam: (Path(assessment.__file__).parent / mod).read_text() for fam, mod in {
        "cisco-acl": "cisco_acl_rules.py", "cisco-routing": "cisco_routing.py", "cisco-extended": "cisco_extended.py",
        "cisco-management": "cisco_mgmt_rules.py"}.items()}
    for fam, text in src.items():
        for rid in assessment.FAMILY_RULES[fam]:
            assert f'"{rid}"' in text, (fam, rid)
    from app.profiles import BUILTIN_RULES
    assert set().union(*assessment.FAMILY_RULES.values()) == set(BUILTIN_RULES)


def test_failing_family_becomes_error_not_pass(monkeypatch):
    def boom(cfg):
        raise RuntimeError("synthetic failure")
    monkeypatch.setitem(assessment.FAMILY_FUNCTIONS, "cisco-acl", boom)
    cfg = parse_config(FIXTURE.read_text(), "r.txt")
    run = assessment.run_rules(cfg)
    assert "cisco-acl" in run.errors
    results = {r["rule_id"]: r for r in assessment.rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True)}
    assert all(results[r]["outcome"] == "ERROR" for r in assessment.FAMILY_RULES["cisco-acl"] if r != "CISCO-026")
    assert results["CISCO-001"]["outcome"] in ("PASS", "FAIL")
    assert any(f.rule_id == "CISCO-003" for f in run.findings)       # other families still ran


def test_evidence_lines_point_at_the_uploaded_file():
    text = FIXTURE.read_text()
    lines = text.splitlines()
    cfg = parse_config(text, "r.txt")
    findings = assessment.run_rules(cfg).findings
    assessment.locate_evidence(text, findings)
    located = 0
    for f in findings:
        assert len(f.evidence_lines) == len(f.evidence)
        for ev, n in zip(f.evidence, f.evidence_lines):
            if n is not None:
                located += 1
                source = " ".join(lines[n - 1].split()).lower()
                text = " ".join(ev.split()).lower()
                if text.startswith("acl: "):
                    assert source.startswith(("ip access-list", "access-list")) and text[5:] in source
                elif text.startswith("seq "):
                    assert source.startswith(text.split()[1].rstrip(":") + " ")
                else:
                    assert text.replace("<redacted>", "") in source or "<REDACTED>" in ev or source.startswith(text)
    assert located >= 20
    snmp = next(f for f in findings if f.rule_id == "CISCO-003")
    assert snmp.evidence_lines[0] and "snmp-server community" in lines[snmp.evidence_lines[0] - 1]
    derived = next(f for f in findings if f.rule_id == "CISCO-022")
    assert derived.evidence_lines == [None]


def test_fingerprint_ignores_file_name_but_finding_id_keeps_v1_rule():
    client = TestClient(app)
    proj = db.create_project(db.create_organization("FP Org")["organization_id"], "FP")["project_id"]
    a = client.post("/api/audits", files=[("files", ("backup-monday.txt", FIXTURE.read_bytes()))], data={"project_id": proj}).json()
    b = client.post("/api/audits", files=[("files", ("backup-tuesday.txt", FIXTURE.read_bytes()))], data={"project_id": proj}).json()
    fa = {f["rule_id"] + f["section"]: f for f in a["files"][0]["findings"]}
    fb = {f["rule_id"] + f["section"]: f for f in b["files"][0]["findings"]}
    k = next(iter(fa))
    assert fa[k]["fingerprint"] == fb[k]["fingerprint"] and fa[k]["finding_id"] != fb[k]["finding_id"]
    assert b["files"][0]["findings"][0]["first_seen"] == a["created_at"]
    assert a["engine_version"] and a["rule_outcomes"]["FAIL"] > 0
    assert all(f["priority_band"] for f in a["files"][0]["findings"])


def test_remediation_script_comments_out_lockout_risks_and_has_no_secrets():
    client = TestClient(app)
    audit = client.post("/api/audits", files=[("files", ("web.cfg", WEB_CFG.encode())), ("files", ("r.txt", FIXTURE.read_bytes()))]).json()
    text = client.get(f"/api/audits/{audit['audit_id']}/remediation/web.cfg").text
    assert "no ip http server" in text.splitlines()
    assert "! REVIEW line vty 0 4" in text and "! REVIEW  transport input ssh" in text
    assert "NOT validated" in text
    full = client.get(f"/api/audits/{audit['audit_id']}/remediation/r.txt").text
    assert "Lab#k3y7" not in full and "interface GigabitEthernet0/0/1" in full


# ------------------------------------------------------------------ isolation
@pytest.fixture()
def secured(monkeypatch):
    monkeypatch.setenv("NETAUDIT_AUTH_ENABLED", "true")
    monkeypatch.setenv("NETAUDIT_TOKEN_SECRET", SECRET)
    LOGIN_THROTTLE.reset()
    client = TestClient(app)
    org_b = next((o for o in db.list_organizations() if o["name"] == "Org B"), None) or db.create_organization("Org B")
    proj_b = next((p for p in db.list_projects(org_b["organization_id"]) if p["name"] == "B1"), None) or db.create_project(org_b["organization_id"], "B1")
    for name, role in ROLE.items():
        if not db.get_user(name):
            salt, digest = hash_password(PW[name])
            db.create_user(name, name, role, salt, digest, [org_b["organization_id"]] if name == "auditB" else None)

    def login(name, otp=None):
        body = {"username": name, "password": PW[name], **({"otp": otp} if otp else {})}
        r = client.post("/api/auth/login", json=body)
        assert r.status_code == 200, r.text
        return {"Authorization": "Bearer " + r.json()["access_token"]}
    yield client, login, proj_b["project_id"]
    LOGIN_THROTTLE.reset()


def test_cross_organization_access_is_not_found(secured):
    client, login, proj_b = secured
    hb, ha = login("auditB"), login("auditA")
    b_cfg = WEB_CFG.replace("WEB1", "ORGB-ONLY-HOST").encode()
    b = client.post("/api/audits", headers=hb, files=[("files", ("b.cfg", b_cfg))], data={"project_id": proj_b}).json()
    aid, fid = b["audit_id"], b["files"][0]["findings"][0]["finding_id"]
    ev = client.post(f"/api/audits/{aid}/evidence", headers=hb, files={"file": ("n.txt", b"note")}).json()
    for method, path in [("get", f"/api/audits/{aid}"), ("get", f"/api/audits/{aid}/csv"), ("get", f"/api/audits/{aid}/pdf"),
                         ("get", f"/api/audits/{aid}/report"), ("get", f"/api/audits/{aid}/coverage"),
                         ("get", f"/api/audits/{aid}/evidence"), ("get", f"/api/evidence/{ev['evidence_id']}/download"),
                         ("get", f"/api/audits/{aid}/remediation/b.cfg"), ("get", f"/api/audits/{aid}/source/b.cfg"),
                         ("get", f"/api/executive/summary?project_id={proj_b}"), ("get", f"/api/audits?project_id={proj_b}")]:
        r = getattr(client, method)(path, headers=ha)
        assert r.status_code in (403, 404), (path, r.status_code)
    assert client.patch(f"/api/audits/{aid}/findings/{fid}", headers=ha, json={"status": "Closed"}).status_code == 404
    assert client.post("/api/audits", headers=ha, files=[("files", ("x.cfg", WEB_CFG.encode()))], data={"project_id": proj_b}).status_code == 404
    assert aid not in json.dumps(client.get("/api/audits", headers=ha).json())
    assert proj_b not in json.dumps(client.get("/api/projects", headers=ha).json())
    assert "ORGB-ONLY-HOST" not in json.dumps(client.get("/api/inventory", headers=ha).json())
    assert client.post("/api/suppressions", headers=ha, json={"audit_id": aid, "finding_id": fid, "status": "False Positive",
                                                              "reason": "x"}).status_code == 404
    # the owner still sees everything
    assert client.get(f"/api/audits/{aid}", headers=hb).status_code == 200
    inv_b = json.dumps(client.get("/api/inventory", headers=hb).json())
    assert "ORGB-ONLY-HOST" in inv_b and "LAB-EDGE-01" not in inv_b


# ------------------------------------------------------------------ suppressions and delta
def test_suppression_applies_now_and_to_later_audits_and_expires():
    client = TestClient(app)
    org = db.create_organization("Supp Org")
    proj = db.create_project(org["organization_id"], "S")["project_id"]
    a = client.post("/api/audits", files=[("files", ("w.cfg", WEB_CFG.encode()))], data={"project_id": proj}).json()
    f = next(x for x in a["files"][0]["findings"] if x["rule_id"] == "CISCO-002")
    r = client.post("/api/suppressions", json={"audit_id": a["audit_id"], "finding_id": f["finding_id"], "status": "Accepted Risk",
                                               "reason": "Web UI needed until migration", "scope": "asset"})
    assert r.status_code == 200 and not r.json()["pending_approval"]
    now = client.get(f"/api/audits/{a['audit_id']}").json()
    assert next(x for x in now["files"][0]["findings"] if x["rule_id"] == "CISCO-002")["status"] == "Accepted Risk"
    later = client.post("/api/audits", files=[("files", ("w2.cfg", WEB_CFG.encode()))], data={"project_id": proj}).json()
    g = next(x for x in later["files"][0]["findings"] if x["rule_id"] == "CISCO-002")
    assert g["status"] == "Accepted Risk" and g["suppression_id"] == r.json()["suppression_id"]
    assert client.post("/api/suppressions", json={"audit_id": a["audit_id"], "finding_id": f["finding_id"], "status": "Accepted Risk",
                                                  "reason": "x", "expires_at": (date.today() - timedelta(days=1)).isoformat()}).status_code == 422
    client.delete(f"/api/suppressions/{r.json()['suppression_id']}")
    again = client.post("/api/audits", files=[("files", ("w3.cfg", WEB_CFG.encode()))], data={"project_id": proj}).json()
    assert next(x for x in again["files"][0]["findings"] if x["rule_id"] == "CISCO-002")["status"] == "Open"


def test_suppression_approval_requires_a_different_user(secured):
    client, login, _ = secured
    org = db.project_organization("default")
    db.put_setting(org, "require_suppression_approval", True)
    try:
        ha, hr = login("auditA"), login("revA")
        a = client.post("/api/audits", headers=ha, files=[("files", ("ap.cfg", WEB_CFG.encode()))]).json()
        f = next(x for x in a["files"][0]["findings"] if x["rule_id"] == "CISCO-001")
        s = client.post("/api/suppressions", headers=hr, json={"audit_id": a["audit_id"], "finding_id": f["finding_id"],
                                                               "status": "False Positive", "reason": "Telnet is blocked upstream"}).json()
        assert s["pending_approval"]
        assert client.post(f"/api/suppressions/{s['suppression_id']}/approve", headers=hr).status_code == 403
        assert client.post(f"/api/suppressions/{s['suppression_id']}/approve", headers=ha).status_code == 403   # Auditor role
        assert client.post(f"/api/suppressions/{s['suppression_id']}/approve", headers=login("adminA")).status_code == 200
    finally:
        db.put_setting(org, "require_suppression_approval", False)


def test_retest_delta_classifies_fixed_still_open_and_new():
    client = TestClient(app)
    org = db.create_organization("Delta Org")
    proj = db.create_project(org["organization_id"], "D")["project_id"]
    before = client.post("/api/audits", files=[("files", ("d.cfg", WEB_CFG.encode()))], data={"project_id": proj}).json()
    fixed_cfg = WEB_CFG.replace("ip http server\n", "").replace("version 17.6", "version 17.6\nip source-route")
    after = client.post("/api/audits", files=[("files", ("d.cfg", fixed_cfg.encode()))], data={"project_id": proj}).json()
    d = client.get(f"/api/audits/{after['audit_id']}/delta", params={"baseline": before["audit_id"]}).json()
    assert "CISCO-002" in {x["rule_id"] for x in d["fixed"]}
    assert "CISCO-001" in {x["rule_id"] for x in d["still_open"]}
    assert d["counts"]["fixed"] >= 1
    assert client.get(f"/api/audits/{after['audit_id']}/delta.csv", params={"baseline": before["audit_id"]}).status_code == 200


# ------------------------------------------------------------------ vulnerability intelligence
def _record(rid, versions, prereq=(), family="ios-xe", kev=False, ranges=None, cvss=8.1):
    entry = {"os_family": family, "versions": list(versions)}
    if ranges:
        entry = {"os_family": family, "versions": [], "ranges": ranges}
    return {"id": rid, "source": "test", "title": f"Synthetic advisory {rid}", "summary": "test", "cvss_score": cvss,
            "kev": kev, "affected": [entry], "prerequisites": list(prereq)}


def test_bundle_signature_hashes_and_schema_are_enforced():
    pem, pub, kid = intel.generate_keypair()
    good = intel.sign_bundle(pem, {"bundle_version": "t1"}, {"data/vulnerabilities.jsonl": json.dumps(_record("TEST-1", ["17.6.6a"])).encode()})
    assert intel.verify_bundle(good, {kid: pub}).records[0]["id"] == "TEST-1"
    with pytest.raises(intel.BundleError, match="not in the trusted keys"):
        intel.verify_bundle(good, {})
    _, other_pub, _ = intel.generate_keypair()
    with pytest.raises(intel.BundleError, match="Signature"):
        intel.verify_bundle(good, {kid: other_pub})
    z = zipfile.ZipFile(io.BytesIO(good))
    tampered = io.BytesIO()
    with zipfile.ZipFile(tampered, "w") as t:
        for n in z.namelist():
            data = z.read(n)
            t.writestr(n, data.replace(b"17.6.6a", b"17.6.6b") if n.startswith("data/") else data)
    with pytest.raises(intel.BundleError, match="SHA-256"):
        intel.verify_bundle(tampered.getvalue(), {kid: pub})
    with pytest.raises(intel.BundleError, match="exact versions only"):
        intel.verify_bundle(intel.sign_bundle(pem, {}, {"data/vulnerabilities.jsonl": json.dumps(
            _record("TEST-3", [], family="ios", ranges=[{"start": "15.0", "end": "15.9"}])).encode()}), {kid: pub})


def test_matching_is_conservative():
    facts = {"os_name": "Cisco IOS XE", "os_build": "17.06.06a"}
    recs = [intel.validate_record(r) for r in [
        _record("WEB", ["17.6.6a"], ["cisco.web_ui_enabled"], kev=True),
        _record("NOPRE", ["17.06.06a"]),
        _record("OTHER", ["17.6.5"]),
        _record("UNKNOWNCHECK", ["17.6.6a"], ["cisco.does_not_exist"])]]
    with_web, _ = intel.match_device("Cisco IOS", facts, "ip http server\n", recs, {"bundle_id": "B"})
    st = {m["vuln_id"]: m["status"] for m in with_web}
    assert st == {"WEB": "affected", "NOPRE": "potentially_affected", "UNKNOWNCHECK": "manual_review"}
    without_web, _ = intel.match_device("Cisco IOS", facts, "no ip http server\n", recs, {"bundle_id": "B"})
    assert {m["vuln_id"]: m["status"] for m in without_web}["WEB"] == "not_affected"
    train_only, note = intel.match_device("Cisco IOS", {"os_name": "Cisco IOS XE", "os_version": "17.6"}, "", recs, {})
    # v2.4: a train-only version matches every build of that train, never above "potentially affected"
    assert {m["vuln_id"]: m["status"] for m in train_only} == {"NOPRE": "potentially_affected", "OTHER": "potentially_affected",
                                                              "UNKNOWNCHECK": "manual_review", "WEB": "not_affected"}
    assert all(m["match"] == "train" for m in train_only) and "release train" in note and "exact build" in note
    forti = [intel.validate_record(_record("FG-SYN", [], family="fortios", ranges=[{"start": "7.0.0", "start_inclusive": True,
                                                                                 "end": "7.0.14", "end_inclusive": False}]))]
    assert intel.match_device("Fortinet FortiGate", {"os_version": "v7.0.12"}, "", forti, {})[0][0]["status"] == "potentially_affected"
    assert intel.match_device("Fortinet FortiGate", {"os_version": "v7.0.14"}, "", forti, {})[0] == []


def test_bundle_import_activation_and_rematch_of_existing_audit():
    client = TestClient(app)
    pem, pub, kid = intel.generate_keypair()
    assert client.post("/api/intel/keys", json={"name": "test key", "public_key": pub}).status_code == 200
    audit = client.post("/api/audits", files=[("files", ("r.txt", FIXTURE.read_bytes()))]).json()
    assert audit["vulnerability_summary"].get("matched", 0) == 0
    bundle = intel.sign_bundle(pem, {"bundle_version": "it-1"}, {"data/vulnerabilities.jsonl": "\n".join(json.dumps(r) for r in [
        _record("SYN-KEV", ["17.6.6a"], kev=True, cvss=9.8), _record("SYN-OTHER", ["16.12.4"])]).encode()})
    r = client.post("/api/intel/bundles", files={"file": ("b.zip", bundle)})
    assert r.status_code == 200, r.text
    assert client.post("/api/intel/bundles", files={"file": ("b.zip", bundle)}).status_code == 409
    summary = client.post(f"/api/audits/{audit['audit_id']}/vulnerabilities/rematch").json()
    assert summary["matched"] == 1 and summary["kev"] == 1
    fresh = client.post("/api/audits", files=[("files", ("r2.txt", FIXTURE.read_bytes()))]).json()
    v = fresh["files"][0]["vulnerabilities"][0]
    assert v["vuln_id"] == "SYN-KEV" and v["status"] == "potentially_affected" and v["priority_band"] == "P1"
    upd = client.patch(f"/api/audits/{fresh['audit_id']}/vulnerabilities/{v['match_id']}", json={"workflow_status": "Mitigated", "analyst_note": "ACL"})
    assert upd.json()["workflow_status"] == "Mitigated"
    client.put("/api/intel/active", json={"bundle_id": None})


def test_builder_parses_nvd_and_kev_without_network(tmp_path):
    from app import intel_builder
    page = {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [{"cve": {
        "id": "CVE-2099-0001", "published": "2099-01-01", "descriptions": [{"lang": "en", "value": "Synthetic"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:cisco:ios_xe:17.06.06a:*:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", "versionEndExcluding": "17.9"},
            {"vulnerable": False, "criteria": "cpe:2.3:h:cisco:asr1006:-:*:*:*:*:*:*:*"}]}]}]}}]}
    recs = intel_builder.nvd_records("cpe:2.3:o:cisco:ios_xe", fetch=lambda url, headers=None, data=None: page, sleep=lambda s: None)
    assert recs[0]["affected"] == [{"os_family": "ios-xe", "versions": ["17.6.6a"], "ranges": [{"end": "17.9", "end_inclusive": False}]}]
    assert intel_builder.apply_kev(recs, {"vulnerabilities": [{"cveID": "CVE-2099-0001", "dateAdded": "2099-02-01"}]}) == 1
    pem, pub, kid = intel.generate_keypair()
    assert intel.verify_bundle(intel_builder.make_bundle(recs, pem, []), {kid: pub}).records[0]["kev"] is True


# ------------------------------------------------------------------ STIG
XCCDF = b"""<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1" id="Synthetic_Cisco_STIG">
  <title>Cisco IOS XE Router NDM Security Technical Implementation Guide (synthetic test)</title>
  <plain-text id="release-info">Release: 9 Benchmark Date: 01 Jan 2099</plain-text>
  <version>3</version>
  <Group id="V-900001"><title>SRG-TEST-1</title>
    <Rule id="SV-900001r1_rule" severity="high"><version>TEST-ND-000010</version><title>Telnet must be disabled.</title>
      <description>&lt;VulnDiscussion&gt;Clear-text management.&lt;/VulnDiscussion&gt;</description>
      <ident system="http://cyber.mil/cci">CCI-000001</ident><fixtext>Use SSH.</fixtext>
      <check system="C-1"><check-content>Review VTY lines.</check-content></check></Rule></Group>
  <Group id="V-900002"><title>SRG-TEST-2</title>
    <Rule id="SV-900002r1_rule" severity="medium"><version>TEST-ND-000020</version><title>Banner required.</title>
      <description>&lt;VulnDiscussion&gt;Banner.&lt;/VulnDiscussion&gt;</description><fixtext>Add banner.</fixtext>
      <check system="C-2"><check-content>Check banner.</check-content></check></Rule></Group>
  <Group id="V-900003"><title>SRG-TEST-3</title>
    <Rule id="SV-900003r1_rule" severity="low"><version>TEST-ND-000030</version><title>Physical security.</title>
      <description>x</description><fixtext>x</fixtext><check system="C-3"><check-content>Inspect.</check-content></check></Rule></Group>
</Benchmark>"""


def test_stig_import_binding_evaluation_review_and_export(secured):
    client, login, _ = secured
    ha, hr = login("adminA"), login("revA")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as z:
        z.writestr("U_Test_STIG/U_Test_Manual-xccdf.xml", XCCDF)
    bench = client.post("/api/stig", headers=ha, files={"file": ("stig.zip", zbuf.getvalue())})
    assert bench.status_code == 200, bench.text
    bid = bench.json()["benchmark_id"]
    assert bench.json()["controls"] == 3
    assert client.post("/api/stig", headers=ha, files={"file": ("stig.xml", XCCDF)}).status_code == 409
    assert client.put(f"/api/stig/{bid}/controls/SV-900001r1_rule/bindings", headers=ha, json={"rule_ids": ["CISCO-001"]}).status_code == 200
    assert client.put(f"/api/stig/{bid}/controls/SV-900002r1_rule/bindings", headers=ha, json={"rule_ids": ["NOPE-1"]}).status_code == 422
    audit = client.post("/api/audits", headers=ha, files=[("files", ("s.cfg", WEB_CFG.encode()))]).json()
    res = client.get(f"/api/audits/{audit['audit_id']}/stig/{bid}", headers=ha).json()["devices"][0]
    by = {r["stig_id"]: r for r in res["results"]}
    assert by["TEST-ND-000010"]["status"] == "Open" and by["TEST-ND-000010"]["category"] == "CAT I"
    assert by["TEST-ND-000020"]["status"] == "Not Reviewed" and by["TEST-ND-000020"]["basis"] == "none"
    body = {"filename": "s.cfg", "control_id": "SV-900003r1_rule", "result": "PASS", "justification": "Rack is locked; checked on site."}
    assert client.put(f"/api/audits/{audit['audit_id']}/stig/{bid}/reviews", headers=login("auditA"), json=body).status_code == 403
    assert client.put(f"/api/audits/{audit['audit_id']}/stig/{bid}/reviews", headers=hr, json=body).status_code == 200
    by = {r["stig_id"]: r for r in client.get(f"/api/audits/{audit['audit_id']}/stig/{bid}", headers=ha).json()["devices"][0]["results"]}
    assert by["TEST-ND-000030"]["status"] == "Not a Finding" and by["TEST-ND-000030"]["basis"] == "manual"
    csv_text = client.get(f"/api/audits/{audit['audit_id']}/stig/{bid}/export.csv", headers=ha).text
    assert "TEST-ND-000010" in csv_text and "Open" in csv_text
    ckl = client.get(f"/api/audits/{audit['audit_id']}/stig/{bid}/checklist/s.cfg", headers=ha)
    assert ckl.status_code == 200 and ckl.headers["content-disposition"].endswith('.ckl"')
    from defusedxml import ElementTree as ET
    root = ET.fromstring(ckl.content)
    vulns = root.findall(".//VULN")
    assert len(vulns) == 3
    status = {v.find("STIG_DATA[VULN_ATTRIBUTE='Rule_Ver']/ATTRIBUTE_DATA").text: v.find("STATUS").text for v in vulns}
    assert status == {"TEST-ND-000010": "Open", "TEST-ND-000020": "Not_Reviewed", "TEST-ND-000030": "NotAFinding"}


def test_stig_import_rejects_entities():
    from app import stig
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><Benchmark>&e;</Benchmark>'
    with pytest.raises(stig.StigError):
        stig.parse_xccdf(evil)


# ------------------------------------------------------------------ MFA
def test_totp_enrolment_login_replay_and_recovery(secured):
    client, login, _ = secured
    h = login("viewA")
    setup = client.post("/api/auth/mfa/setup", headers=h).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/") and "<svg" in setup["qr_svg"]
    step = int(time.time() // 30)
    assert client.post("/api/auth/mfa/enable", headers=h, json={"code": "000000" if mfa.totp(setup["secret"], step) != "000000" else "111111"}).status_code == 422
    enabled = client.post("/api/auth/mfa/enable", headers=h, json={"code": mfa.totp(setup["secret"], step)}).json()
    codes = enabled["recovery_codes"]
    assert len(codes) == 8
    r = client.post("/api/auth/login", json={"username": "viewA", "password": PW["viewA"]})
    assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    # same step was used for enrolment: replay is refused, next step works
    assert client.post("/api/auth/login", json={"username": "viewA", "password": PW["viewA"], "otp": mfa.totp(setup["secret"], step)}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "viewA", "password": PW["viewA"], "otp": mfa.totp(setup["secret"], step + 1)}).status_code == 200
    assert client.post("/api/auth/login", json={"username": "viewA", "password": PW["viewA"], "otp": codes[0]}).status_code == 200
    assert client.post("/api/auth/login", json={"username": "viewA", "password": PW["viewA"], "otp": codes[0]}).status_code == 401
    stored = db.mfa_state("viewA")["mfa_secret"]
    assert setup["secret"] not in stored
    client.post("/api/users/viewA/mfa/reset", headers=login("adminA"))
    assert not db.mfa_state("viewA")["mfa_enabled"]


# ------------------------------------------------------------------ governance, snapshots, upgrade
def test_activity_log_is_hash_chained_and_append_only():
    db.log_activity("tester", "TEST_EVENT", "x")
    assert db.verify_activity_chain()["valid"]
    with db.connect() as c:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            c.execute("UPDATE activity_logs SET action='EDITED' WHERE id=(SELECT MAX(id) FROM activity_logs)")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            c.execute("DELETE FROM activity_logs")


def test_snapshots_are_redacted_and_encrypted():
    from app import snapshots
    client = TestClient(app)
    audit = client.post("/api/audits", files=[("files", ("r.txt", FIXTURE.read_bytes()))]).json()
    view = client.get(f"/api/audits/{audit['audit_id']}/source/r.txt", params={"start": 1, "end": 0}).json()
    text = "\n".join(x["text"] for x in view["lines"])
    assert view["total_lines"] == len(FIXTURE.read_text().splitlines())
    assert "Lab#k3y7" not in text and "snmp-server community" in text
    raw = (snapshots.directory() / audit["audit_id"] / "0.bin").read_bytes()
    assert b"snmp-server" not in raw and b"hostname" not in raw
    key = snapshots._key_path()
    if key.exists() and os.name == "posix":
        assert oct(key.stat().st_mode & 0o777) == "0o600"


def test_backup_contains_database_and_manifest_without_key():
    client = TestClient(app)
    r = client.get("/api/admin/backup")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert "netaudit.db" in names and "manifest.json" in names
    assert not any(n.endswith(".key") for n in names)
    assert "data key is not included" in json.loads(z.read("manifest.json"))["note"]


def test_v171_database_upgrades_without_losing_data(tmp_path):
    src = Path(__file__).parent / "fixtures" / "v171_sample.db"
    copy = tmp_path / "old.db"
    shutil.copy(src, copy)
    before = src.read_bytes()
    up = Database(copy)
    assert up.schema_version() == 5
    assert len(up.list_audits(50)) == 2
    audit = json.loads(up.get_audit("4cdc7a62-eade-48fb-97c2-46b0aa6c888d"))
    f = next(x for d in audit["files"] for x in d["findings"] if x["finding_id"] == "NA-E6BCC8F23F")
    assert f["status"] == "Accepted Risk" and f["analyst_note"] == "v1 note"
    inv = up.scoped_inventory(None)
    assert any(d["owner"] == "NOC" and d["business_criticality"] == "High" for d in inv)
    assert up.user_organizations("legacyviewer") == {o["organization_id"] for o in up.list_organizations()}
    assert up.verify_activity_chain()["valid"]
    Database(copy)                                   # migrations are idempotent
    assert up.schema_version() == 5
    assert src.read_bytes() == before                # the fixture itself is untouched


REUSED = """hostname REUSE1
version 17.6
snmp-server group Zq7SecretComm v3 auth read Zq7SecretComm_V3
snmp-server view Zq7SecretComm_V3 iso included
snmp-server community Zq7SecretComm RO
snmp-server host 10.1.1.1 version 2c Hk2OtherComm
snmp-server host 10.1.1.2 version 3 priv Zq7SecretComm_V3
line vty 0 4
 transport input telnet
"""


def test_reused_community_string_never_appears_anywhere():
    """Regression: a community string reused as an SNMPv3 group/view name leaked through descriptions and evidence."""
    client = TestClient(app)
    audit = client.post("/api/audits", files=[("files", ("reuse.cfg", REUSED.encode()))]).json()
    aid = audit["audit_id"]
    assert "Zq7SecretComm" not in json.dumps(audit) and "Hk2OtherComm" not in json.dumps(audit)
    group = next(f for f in audit["files"][0]["findings"] if f["rule_id"] == "CISCO-035")
    assert "<REDACTED>" in group["description"] and group["evidence_lines"][0] == 3
    for ext in ("csv", "xlsx", "pdf", "report"):
        body = client.get(f"/api/audits/{aid}/{ext}").content
        if ext == "xlsx":
            body = b"".join(zipfile.ZipFile(io.BytesIO(body)).read(n) for n in zipfile.ZipFile(io.BytesIO(body)).namelist())
        if ext == "pdf":
            pypdf = pytest.importorskip("pypdf")
            body = "".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(body)).pages).encode()
        assert b"Zq7SecretComm" not in body and b"Hk2OtherComm" not in body, ext
    source = client.get(f"/api/audits/{aid}/source/reuse.cfg").text
    assert "Zq7SecretComm" not in source and "Hk2OtherComm" not in source and "snmp-server group" in source
    script = client.get(f"/api/audits/{aid}/remediation/reuse.cfg").text
    assert "Zq7SecretComm" not in script
    diff = client.post("/api/compare", files={"baseline": ("a.cfg", REUSED.encode()),
                                              "current": ("b.cfg", REUSED.replace("iso included", "iso excluded").encode())}).json()
    assert "Zq7SecretComm" not in json.dumps(diff)
