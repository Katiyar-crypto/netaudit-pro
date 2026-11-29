"""Regression test on a synthetic IOS XE 17.6 edge router captured as a terminal session log.

The fixture (fixtures/lab_edge_iosxe176.txt) was written for these tests and describes no real
device. It is a PuTTY log: prompts, 'show running-config', 'show inventory' and
'show ip interface brief'. Addresses are RFC 1918 or documentation ranges; keys, hashes
and serials are invented.
"""
import io
import time
import zipfile
from collections import Counter
from pathlib import Path

import pytest

from app.parser import parse_config
from app.rules import audit_config

FIXTURE = Path(__file__).parent / "fixtures" / "lab_edge_iosxe176.txt"
DECODED_BGP_KEY = "Lab#k3y7"        # the BGP password's type 7 value decodes to this; it must never appear in output

EXPECTED = Counter({
    "CISCO-002": 1, "CISCO-003": 1, "CISCO-006": 1, "CISCO-008": 1, "CISCO-012": 2, "CISCO-013": 1, "CISCO-015": 1,
    "CISCO-021": 1, "CISCO-022": 1, "CISCO-024": 1, "CISCO-025": 1, "CISCO-026": 1, "CISCO-027": 1, "CISCO-028": 1,
    "CISCO-029": 1, "CISCO-037": 1, "CISCO-038": 1, "CISCO-042": 1, "CISCO-043": 1, "CISCO-053": 1, "CISCO-057": 1,
    "CISCO-058": 1, "CISCO-059": 1, "CISCO-060": 2, "CISCO-062": 1, "CISCO-063": 1, "CISCO-065": 2, "CISCO-069": 1,
    "CISCO-072": 1, "CISCO-073": 1, "CISCO-074": 1, "CISCO-075": 1, "CISCO-076": 1, "CISCO-078": 1, "CISCO-079": 1,
    "CISCO-080": 1, "CISCO-085": 1, "GEN-003": 1,
})


@pytest.fixture(scope="module")
def result():
    cfg = parse_config(FIXTURE.read_text(), FIXTURE.name)
    start = time.perf_counter()
    findings = audit_config(cfg)
    return cfg, findings, time.perf_counter() - start


def by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def text(findings):
    return "\n".join(f"{f.title} {f.description} {' '.join(f.evidence)}" for f in findings)


def test_exact_expected_findings(result):
    _, findings, elapsed = result
    assert Counter(f.rule_id for f in findings) == EXPECTED
    assert elapsed < 3


def test_session_log_handling_and_device_facts(result):
    cfg, findings, _ = result
    facts = cfg.metadata["device_facts"]
    assert cfg.vendor == "Cisco IOS" and facts["os_name"] == "Cisco IOS XE"
    assert facts["model"] == "C8300-1N1S-4T2X" and facts["os_build"] == "17.06.06a"
    assert facts["serial_number"] == "FXS9999B002"                       # chassis serial from 'show inventory'
    assert facts["serial_mismatch"]["license_udi_serial"] == "FXS9999A001"
    assert "IP-Address" not in text(findings)                           # 'show ip interface brief' after 'end' is not config


def test_permit_all_and_conflicting_entries(result):
    _, f, _ = result
    hit = by_rule(f, "CISCO-058")[0]
    assert hit.section.endswith("CAMPUS_IN") and "GigabitEthernet0/0/1" in " ".join(hit.evidence)
    lan = next(x for x in by_rule(f, "CISCO-012") if x.section.endswith("CAMPUS_IN"))
    assert lan.severity == "Medium" and "seq 70 deny is covered by seq 20 permit [CONFLICT]" in lan.evidence
    acl10 = next(x for x in by_rule(f, "CISCO-012") if x.section.endswith(" 10"))
    assert "entry 2 deny is covered by entry 1 permit [CONFLICT]" in acl10.evidence     # numbered ACLs have no seq


def test_route_filters_and_management_acls_are_not_traffic_filters(result):
    _, f, _ = result
    traffic = [x for x in f if x.rule_id in {f"CISCO-0{n}" for n in range(58, 67)} | {"CISCO-084"}]
    assert traffic and all(x.section.endswith(("CAMPUS_IN", "WAN_IN")) for x in traffic)
    assert "UPSTREAM-ROUTES" not in text(f)          # used by a BGP neighbour distribute-list: referenced, not a traffic filter
    assert "SNMP" not in " ".join(x.section for x in traffic)


def test_only_the_unreferenced_acl_is_reported_unused(result):
    _, f, _ = result
    ev = " ".join(by_rule(f, "CISCO-013")[0].evidence)
    assert "OLD-MGMT" in ev and "SNMP" not in ev and "UPSTREAM-ROUTES" not in ev and "WAN_IN" not in ev


def test_router_has_no_switching_false_positives(result):
    _, f, _ = result
    assert not {x.rule_id for x in f} & {"CISCO-045", "CISCO-046", "CISCO-047", "CISCO-049", "CISCO-051"}


def test_shut_subinterfaces_and_hardened_interfaces_are_excluded(result):
    _, f, _ = result
    for rule in ("CISCO-042", "CISCO-043"):
        ev = " ".join(by_rule(f, rule)[0].evidence)
        assert ".657" not in ev and ".658" not in ev and "0/0/2" not in ev and "0/0/3" not in ev and "Loopback" not in ev
    unused = " ".join(by_rule(f, "CISCO-080")[0].evidence)
    assert "Loopback100" in unused and "Loopback0 " not in unused


def test_eigrp_authentication_checked_per_interface(result):
    _, f, _ = result
    ev = " ".join(by_rule(f, "CISCO-021")[0].evidence)
    assert "GigabitEthernet0/0/2" in ev and "GigabitEthernet0/0/3" not in ev


def test_management_and_credential_findings(result):
    _, f, _ = result
    assert "LAB-PWPOLICY" in " ".join(by_rule(f, "CISCO-073")[0].evidence)
    assert "exec-timeout 60 0" in by_rule(f, "CISCO-028")[0].evidence
    assert "BGP neighbor 198.51.100.1" in " ".join(by_rule(f, "CISCO-074")[0].evidence)
    assert all("withheld" in e for e in by_rule(f, "CISCO-075")[0].evidence)
    assert "LABGROUP" in " ".join(by_rule(f, "CISCO-057")[0].evidence)


def test_findings_never_contain_decoded_or_original_secrets(result):
    cfg, f, _ = result
    blob = text(f)
    assert DECODED_BGP_KEY not in blob and "LABSNMP" not in blob
    for token in ("0527070D62471D104E", "09604F0B542E120B462D083A2325656162", "$9$Lb3xQmK8vR2tYp"):
        assert token not in blob


def test_reports_never_contain_decoded_secret():
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    audit = client.post("/api/audits", files=[("files", (FIXTURE.name, FIXTURE.read_bytes()))]).json()
    assert audit["risk_level"] in ("High", "Critical") and 0 < audit["risk_score"] <= 100
    for path in ("csv", "xlsx", "pdf", "report"):
        body = client.get(f"/api/audits/{audit['audit_id']}/{path}").content
        assert DECODED_BGP_KEY.encode() not in body and b"LABSNMP" not in body
        if path == "pdf":
            pypdf = pytest.importorskip("pypdf")
            assert DECODED_BGP_KEY not in "".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(body)).pages)
        if path == "xlsx":
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                assert not any(DECODED_BGP_KEY.encode() in z.read(n) or b"LABSNMP" in z.read(n) for n in z.namelist())
