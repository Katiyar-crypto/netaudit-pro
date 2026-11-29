"""v2.6.0: open data sources added to the vulnerability bundle.

1. Public exploit signals per CVE (VulnCheck KEV, Exploit-DB, Metasploit, Nuclei, PoC on GitHub), in the column layout of
   github.com/t0sche/cvss-bt.
2. Software lifecycle dates from endoflife.date (IOS XE, FortiOS, PAN-OS): GEN-004 and GEN-005.

All inputs are synthetic.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import audit_service, intel
from app.intel_builder import (apply_exploit_signals, lifecycle_from_products, load_exploit_signals, make_bundle,
                               parse_eol_product)
from app.main import app
from app.models import DeviceSummary, Finding

LAB = Path(__file__).parent / "fixtures" / "lab_edge_iosxe176.txt"

# ----------------------------------------------------------------------------- exploit signals
CSV = """cve,cvss-bt_score,epss,cisa_kev,vulncheck_kev,exploitdb,metasploit,nuclei,poc_github,exploit_maturity_source
CVE-2099-0001,9.8,0.01,False,True,False,True,False,True,metasploit
CVE-2099-0002,7.5,0.02,False,False,True,False,False,False,exploitdb
CVE-2099-0003,5.0,0.01,False,False,False,False,False,False,
not-a-cve,1,0,False,True,True,True,True,True,
"""


def test_load_exploit_signals(tmp_path):
    p = tmp_path / "cvss-bt.csv"
    p.write_text(CSV)
    sig, meta = load_exploit_signals(p)
    assert sig == {"CVE-2099-0001": {"vulncheck_kev": True, "exploits": ["metasploit", "poc-github"]},
                   "CVE-2099-0002": {"vulncheck_kev": False, "exploits": ["exploit-db"]}}
    assert "CVE-2099-0003" not in sig and meta["cves_with_signals"] == 2


def test_load_exploit_signals_rejects_other_layouts(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("cve,epss\nCVE-2099-0001,0.5\n")
    with pytest.raises(SystemExit):
        load_exploit_signals(p)


def test_apply_signals_and_validation_whitelist():
    recs = [{"id": "cisco-sa-x", "cves": ["CVE-2099-0001", "CVE-2099-0002"]}]
    assert apply_exploit_signals(recs, {"CVE-2099-0001": {"vulncheck_kev": True, "exploits": ["metasploit"]},
                                        "CVE-2099-0002": {"vulncheck_kev": False, "exploits": ["exploit-db"]}}) == 1
    assert recs[0]["vulncheck_kev"] is True and recs[0]["exploits"] == ["exploit-db", "metasploit"]
    clean = intel.validate_record({"id": "CVE-2099-0009", "affected": [{"os_family": "asa", "versions": ["9.16(4)"]}],
                                   "exploits": ["metasploit", "rm -rf", "nuclei"], "vulncheck_kev": 1})
    assert clean["exploits"] == ["metasploit", "nuclei"] and clean["vulncheck_kev"] is True


@pytest.mark.parametrize("kev,vc,exploits,epss,cvss,expected", [
    (False, True, [], 0.01, 9.0, "Critical"),               # VulnCheck KEV counts as known exploitation
    (False, False, ["metasploit"], 0.01, 9.0, "High"),       # a ready-made attack module counts as likely
    (False, False, ["nuclei"], 0.01, 6.0, "Monitor"),
    (False, False, ["poc-github", "exploit-db"], 0.01, 9.8, "Defer"),   # proof-of-concept code alone does not promote
    (True, False, ["metasploit"], 0.9, 9.8, "Critical"),
])
def test_exploit_class_with_signals(kev, vc, exploits, epss, cvss, expected):
    cls, reason = intel.exploit_class(kev, epss, cvss, vc, exploits)
    assert cls == expected
    if cls == "High":
        assert "Metasploit" in reason


def test_priority_counts_attack_modules():
    from app.assessment import priority
    plain = priority("Medium", "internal", "Unassigned")[0]
    armed, _, factors = priority("Medium", "internal", "Unassigned", exploits=["nuclei"])
    assert armed > plain and any(f["name"] == "public exploit" and f["value"] == "Nuclei" for f in factors)


# ----------------------------------------------------------------------------- software lifecycle
PRODUCT = """---
title: Example OS
eolColumn: Security Support
# comments in front matter are ignored
releases:
  - releaseCycle: "17.15"
    lts: true
    releaseDate: 2024-08-09
    eoas: 2027-03-30
    eol: 2028-09-30
    link: https://www.cisco.com/c/en/us/products/collateral/ios-xe-17-15-x-eol.html

  - releaseCycle: "17.12"
    lts: true
    releaseDate: 2023-08-01
    eoas: 2026-02-28
    eol: 2027-09-30
    link: https://www.cisco.com/c/en/us/products/collateral/ios-xe-17-12-x-eol.html

  - releaseCycle: "17.9"
    lts: true
    releaseDate: 2022-08-01
    eoas: 2025-02-28
    eol: 2026-12-31 # projected
    link: https://www.cisco.com/c/en/us/support/ios-xe-17-9/model.html

  - releaseCycle: "17.6"
    lts: true
    releaseDate: 2021-07-30
    eoas: 2024-03-31
    eol: 2024-09-30
    link: https://www.cisco.com/c/en/us/products/collateral/ios-xe-17-6-x-eol.html

  - releaseCycle: "26.1"
    releaseDate: 2026-06-03
    eoas: false
    eol: false

---

> Body text with releaseCycle: "99.9" is not front matter.
"""


@pytest.fixture(scope="module")
def lifecycle():
    return {"source": "test", "products": lifecycle_from_products({"cisco-ios-xe": PRODUCT})}


def test_parse_endoflife_product():
    rows = parse_eol_product(PRODUCT)
    assert [r["cycle"] for r in rows] == ["17.15", "17.12", "17.9", "17.6", "26.1"]
    assert rows[2]["eol"] == "2026-12-31" and rows[4]["eol"] is False and rows[0]["lts"] is True


def test_projected_dates_and_bulletins(lifecycle):
    rows = {r["cycle"]: r for r in lifecycle["products"]["ios-xe"]}
    assert rows["17.6"]["official"] and rows["17.6"]["link"].endswith("ios-xe-17-6-x-eol.html")
    assert not rows["17.9"]["official"] and rows["17.9"]["link"] == ""      # model page, not an end-of-life bulletin


@pytest.mark.parametrize("version,status", [
    ("17.06.06a", "unsupported"), ("17.6", "unsupported"),     # exact build or release train
    ("17.12.4", "maintenance_ended"), ("17.9.5", "ending_soon"), ("17.15.1", "supported"), ("16.12.4", None),
])
def test_lifecycle_status(lifecycle, version, status):
    st = intel.lifecycle_status("ios-xe", version, lifecycle, "2026-11-29")
    assert (st["status"] if st else None) == status


def test_upgrade_suggestions_prefer_supported_lts(lifecycle):
    st = intel.lifecycle_status("ios-xe", "17.6.6a", lifecycle, "2026-11-29")
    assert [u["cycle"] for u in st["upgrade_to"]] == ["17.15", "17.12", "17.9", "26.1"]


def _device():
    from app.parser import parse_config
    cfg = parse_config(LAB.read_text(), LAB.name)
    return DeviceSummary(filename=LAB.name, vendor=cfg.vendor, hostname=cfg.hostname,
                         device_facts=cfg.metadata["device_facts"], asset_key="lab-edge")


def test_lifecycle_finding_created_kept_and_removed(lifecycle):
    bundle = {"manifest": {"lifecycle": lifecycle}}
    d = _device()
    audit_service.lifecycle_findings(d, bundle, "2026-11-29")
    f = [x for x in d.findings if x.rule_id == "GEN-004"]
    assert len(f) == 1 and f[0].severity == "High" and "17.6 reached the end" in f[0].description
    assert "17.15 (LTS, supported until 2028-09-30)" in f[0].recommendation
    assert any(e.startswith("Source: Cisco end-of-life bulletin") for e in f[0].evidence)
    assert f[0].fingerprint and f[0].finding_id and f[0].compliance_refs
    f[0].status, f[0].analyst_note = "Accepted Risk", "upgrade booked for Q1"
    audit_service.lifecycle_findings(d, bundle, "2026-11-29")            # matching again keeps the workflow
    again = [x for x in d.findings if x.rule_id == "GEN-004"]
    assert len(again) == 1 and again[0].status == "Accepted Risk" and again[0].analyst_note == "upgrade booked for Q1"
    audit_service.lifecycle_findings(d, {"manifest": {}}, "2026-11-29")    # a bundle without lifecycle data removes it
    assert not [x for x in d.findings if x.rule_id.startswith("GEN-00") and x.rule_id in ("GEN-004", "GEN-005")]


def test_nearing_end_of_support_is_low(lifecycle):
    d = _device()
    d.device_facts = {**d.device_facts, "os_build": "17.09.05", "os_version": "17.9"}
    audit_service.lifecycle_findings(d, {"manifest": {"lifecycle": lifecycle}}, "2026-11-29")
    f = [x for x in d.findings if x.rule_id == "GEN-005"]
    assert len(f) == 1 and f[0].severity == "Low" and "security support ends on 2026-12-31" in f[0].description
    assert any("projection" in e for e in f[0].evidence)


def test_lifecycle_and_signals_through_signed_bundle_and_api(lifecycle):
    client = TestClient(app)
    pem, pub, kid = intel.generate_keypair()
    assert client.post("/api/intel/keys", json={"name": "open data test", "public_key": pub}).status_code == 200
    rec = {"id": "CVE-2099-0101", "source": "test", "title": "t", "summary": "t", "cvss_score": 8.1, "kev": False,
           "affected": [{"os_family": "ios-xe", "versions": ["17.6.6a"], "ranges": []}], "epss": 0.01, "epss_percentile": 0.4,
           "vulncheck_kev": False, "exploits": ["metasploit"]}
    blob = make_bundle([rec], pem, [{"name": "test"}], version="t260", lifecycle=lifecycle)
    assert intel.verify_bundle(blob, {kid: pub}).manifest["lifecycle"]["products"]["ios-xe"]
    r = client.post("/api/intel/bundles", files={"file": ("b.zip", blob)})
    assert r.status_code == 200, r.text
    client.put("/api/intel/active", json={"bundle_id": r.json()["bundle_id"]})
    try:
        audit = client.post("/api/audits", files=[("files", ("lab.txt", LAB.read_bytes()))]).json()
        d = audit["files"][0]
        assert [f["rule_id"] for f in d["findings"]].count("GEN-004") == 1
        assert audit["total_findings"] == len(d["findings"]) and audit["severity_counts"]["High"] == sum(f["severity"] == "High" for f in d["findings"])
        v = d["vulnerabilities"][0]
        assert v["exploits"] == ["metasploit"] and v["exploit_class"] == "High" and v["priority_band"] in ("P1", "P2")
        assert audit["vulnerability_summary"]["attack_module"] == 1 and audit["vulnerability_summary"]["lifecycle"] is True
        csv = client.get(f"/api/audits/{audit['audit_id']}/csv").text
        assert "GEN-004" in csv
    finally:
        client.put("/api/intel/active", json={"bundle_id": None})
