"""v2.5.0: methods taken from published research (docs/RESEARCH.md).

1. Firewall rule anomalies after Al-Shaer and Hamed's taxonomy: shadowing (also by a combination of earlier rules),
   correlation, generalization and redundancy (also redundancy to a later, broader rule).
2. Vulnerability prioritisation by exploit likelihood: EPSS and CISA KEV chained with CVSS, using the thresholds of
   "Vulnerability Management Chaining" (arXiv 2506.01220).

All inputs are synthetic.
"""
from __future__ import annotations

import gzip
import json
import random
import time

import pytest

from app import intel
from app.assessment import priority
from app.intel_builder import apply_epss, load_epss
from app.parser import parse_config
from app.rulebase import asa as rb_asa, correlated, redundant, shadowed, summary
from app.rules import audit_config

ASA = """ASA Version 9.16(4)
hostname fw-anom
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.252
object network PARTNER
 fqdn partner.example.net
access-list IN extended permit tcp 10.1.0.0 255.255.255.0 host 10.9.9.9 eq 443
access-list IN extended deny tcp 10.1.0.0 255.255.0.0 host 10.9.9.9 eq 443
access-list IN extended permit tcp 10.2.0.0 255.255.255.0 any eq 22
access-list IN extended permit tcp 10.2.0.0 255.255.255.128 host 10.8.8.8 eq 22
access-list IN extended permit tcp 10.3.0.0 255.255.255.128 host 10.7.7.7 eq 80
access-list IN extended permit tcp 10.3.0.128 255.255.255.128 host 10.7.7.7 eq 80
access-list IN extended deny tcp 10.3.0.0 255.255.255.0 host 10.7.7.7 eq 80
access-list IN extended deny tcp 10.4.0.0 255.255.255.0 10.6.0.0 255.255.0.0 eq 25
access-list IN extended permit tcp 10.4.0.0 255.255.0.0 10.6.6.0 255.255.255.0 eq 25
access-list IN extended permit tcp host 10.5.5.5 host 10.6.6.6 eq 993
access-list IN extended permit tcp 10.5.5.0 255.255.255.0 host 10.6.6.6 eq 993
access-list IN extended deny tcp object PARTNER host 10.6.6.7 eq 993
access-list IN extended permit tcp 10.5.0.0 255.255.0.0 host 10.6.6.7 eq 993
access-list IN extended deny ip any any log
access-group IN in interface outside
"""


@pytest.fixture(scope="module")
def asa_findings():
    return {f.rule_id: f for f in audit_config(parse_config(ASA, "fw.cfg"))}


@pytest.fixture(scope="module")
def asa_bases():
    return rb_asa.build(ASA)


# ----------------------------------------------------------------------------- rule-base anomalies
def test_shadowing_by_a_combination_of_earlier_rules(asa_findings):
    ev = " ".join(asa_findings["ASA-024"].evidence)
    assert "deny 10.3.0.0/24 -> 10.7.7.7 [tcp/80]) is fully covered by earlier rules taken together, split by src" in ev
    assert "deny is never applied" in ev


def test_redundancy_to_a_later_broader_rule(asa_findings):
    ev = asa_findings["ASA-025"].evidence
    assert any("10.5.5.5 -> 10.6.6.6" in e and "covered by later IN line" in e for e in ev)
    assert any("10.2.0.0/25 -> 10.8.8.8" in e and "covered by earlier" in e for e in ev)       # classic case still reported
    # an explicit deny above the final 'deny ip any any' is kept on purpose and is not reported
    assert not any("deny 10.1.0.0/16" in e for e in ev)


def test_correlation_with_opposite_actions(asa_findings):
    f = asa_findings["ASA-032"]
    assert f.severity == "Low" and len(f.evidence) == 1
    assert "allow 10.4.0.0/16 -> 10.6.6.0/24 [tcp/25]) partly overlaps earlier IN line" in f.evidence[0]
    assert "earlier rule's deny applies" in f.evidence[0]


def test_ipv4_catch_all_is_not_correlated_with_any_rules():
    text = ASA.replace("access-list IN extended deny ip any any log", "access-list IN extended permit udp any host 4.2.2.2 range 33400 33499\n"
                       "access-list IN extended deny ip any4 any4 log")
    f = [x for x in audit_config(parse_config(text, "fw.cfg")) if x.rule_id == "ASA-032"]
    assert len(f[0].evidence) == 1 and "any4" not in f[0].evidence[0] and "0.0.0.0/0 -> 0.0.0.0/0" not in f[0].evidence[0]


def test_unresolved_names_never_produce_correlation(asa_findings):
    assert "partner" not in " ".join(asa_findings["ASA-032"].evidence).lower()
    assert "10.6.6.7" not in " ".join(asa_findings["ASA-032"].evidence)


def test_generalization_is_counted_not_reported(asa_bases):
    s = summary(asa_bases)
    # line 10 (deny 10.1.0.0/16) generalises line 9 (permit 10.1.0.0/24); line 15 generalises lines 13 and 14.
    # The final 'deny ip any any' generalises every permit by definition and is left out.
    assert s["generalizations"] == 3
    assert s["shadowed_by_combination"] == 1 and s["redundant_to_later_rule"] == 1 and s["correlated_pairs"] == 1
    assert s["pairwise_truncated"] is False


def test_dense_overlapping_rule_base_stays_fast():
    rng = random.Random(2)
    lines = [f"access-list BIG extended {rng.choice(['permit', 'deny'])} tcp 10.{rng.randint(0, 3)}.0.0 255.255.{rng.choice([0, 128, 192])}.0 "
             f"10.200.{rng.randint(0, 3)}.0 255.255.{rng.choice([0, 252, 255])}.0 range {rng.randint(1, 500)} {rng.randint(501, 2000)}"
             for _ in range(3000)]
    t = time.perf_counter()
    bases = rb_asa.build("\n".join(lines + ["access-group BIG in interface outside"]))
    shadowed(bases), redundant(bases), correlated(bases)
    assert time.perf_counter() - t < 10
    assert summary(bases)["pairwise_truncated"] is True     # pairwise scan stops at PAIR_LIMIT rules


PANOS = """set deviceconfig system hostname pa-anom
set zone untrust network layer3 ethernet1/1
set zone trust network layer3 ethernet1/2
set address net-a ip-netmask 10.10.0.0/24
set address net-b ip-netmask 10.10.0.0/16
set address srv-1 ip-netmask 10.20.0.0/24
set address srv-2 ip-netmask 10.20.0.0/16
set rulebase security rules block-a from trust to untrust source net-a destination srv-2 application any service service-http action deny
set rulebase security rules allow-b from trust to untrust source net-b destination srv-1 application any service service-http action allow
"""


def test_panos_correlation():
    f = [x for x in audit_config(parse_config(PANOS, "pa.set")) if x.rule_id == "PANOS-023"]
    assert f and "rule 'allow-b'" in f[0].evidence[0] and "rule 'block-a'" in f[0].evidence[0]


FGT = """#config-version=FG100F-7.2.8-FW-build1639-240313:opmode=0:vdom=0:user=admin
config system global
    set hostname "fw-anom"
end
config firewall address
    edit "net-a"
        set subnet 10.10.0.0 255.255.255.0
    next
    edit "net-b"
        set subnet 10.10.0.0 255.255.0.0
    next
    edit "srv-1"
        set subnet 10.20.0.0 255.255.255.0
    next
    edit "srv-2"
        set subnet 10.20.0.0 255.255.0.0
    next
end
config firewall policy
    edit 1
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "net-a"
        set dstaddr "srv-2"
        set action deny
        set schedule "always"
        set service "HTTP"
    next
    edit 2
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "net-b"
        set dstaddr "srv-1"
        set action accept
        set schedule "always"
        set service "HTTP"
        set logtraffic all
    next
end
"""


def test_fortigate_correlation():
    f = [x for x in audit_config(parse_config(FGT, "fgt.conf")) if x.rule_id == "FGT-020"]
    assert len(f) == 1 and f[0].section == "policy 2" and "earlier policy 1" in f[0].description


# ----------------------------------------------------------------------------- EPSS and exploit classes
def test_load_official_epss_file(tmp_path):
    body = "#model_version:v2025.03.14,score_date:2026-11-29T12:55:00Z\ncve,epss,percentile\nCVE-2099-0001,0.91000,0.99500\nCVE-2099-0002,0.00100,0.10000\n"
    p = tmp_path / "epss_scores-2026-11-29.csv.gz"
    p.write_bytes(gzip.compress(body.encode()))
    scores, meta = load_epss(p)
    assert scores["CVE-2099-0001"] == (0.91, 0.995) and meta["model_version"] == "v2025.03.14" and meta["cves"] == 2


def test_load_mirror_file_computes_percentiles(tmp_path):
    p = tmp_path / "cvss-bt.csv"
    p.write_text("cve,cvss-bt_score,epss,cisa_kev\nCVE-2099-0001,9.0,0.5,False\nCVE-2099-0002,5.0,0.1,False\nCVE-2099-0003,5.0,0.9,False\nbad,1,x,False\n")
    scores, meta = load_epss(p)
    assert set(scores) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}
    assert scores["CVE-2099-0003"] == (0.9, 1.0) and scores["CVE-2099-0002"][1] == pytest.approx(1 / 3)
    assert meta["percentile"] == "computed from this file"


def test_apply_epss_takes_the_highest_cve_score():
    recs = [{"id": "cisco-sa-x", "cves": ["CVE-2099-0001", "CVE-2099-0002"]}, {"id": "CVE-2099-0009"}]
    assert apply_epss(recs, {"CVE-2099-0001": (0.2, 0.9), "CVE-2099-0002": (0.6, 0.98)}) == 1
    assert recs[0]["epss"] == 0.6 and recs[0]["epss_percentile"] == 0.98 and "epss" not in recs[1]


@pytest.mark.parametrize("kev,epss,cvss,expected", [
    (True, 0.01, 9.9, "Critical"),          # exploited in the wild, low prediction: KEV decides
    (False, 0.40, 8.6, "High"),
    (False, 0.088, 7.0, "High"),            # both thresholds are inclusive
    (False, 0.087, 9.8, "Defer"),
    (True, 0.95, 5.3, "Monitor"),
    (False, 0.50, 6.9, "Monitor"),
    (True, None, None, "Critical"),         # missing CVSS is not treated as low
    (False, None, 9.8, "Defer"),
])
def test_exploit_class(kev, epss, cvss, expected):
    assert intel.exploit_class(kev, epss, cvss)[0] == expected


def _rec(i, epss, kev=False, cvss=8.0):
    return intel.validate_record({"id": f"CVE-2099-{i:04d}", "source": "test", "title": "t", "summary": "t", "kev": kev, "cvss_score": cvss,
                                  "affected": [{"os_family": "asa", "versions": ["9.16(4)"], "ranges": []}], "epss": epss, "epss_percentile": 0.5})


def test_matching_sorts_by_exploit_class_then_epss():
    recs = [_rec(1, 0.001), _rec(2, 0.30), _rec(3, 0.001, kev=True), _rec(4, 0.95, cvss=5.0), _rec(5, 0.6)]
    m, _ = intel.match_device("Cisco ASA", {"os_version": "9.16(4)"}, "", recs, {})
    assert [(x["vuln_id"][-1], x["exploit_class"]) for x in m] == [("3", "Critical"), ("5", "High"), ("2", "High"), ("4", "Monitor"), ("1", "Defer")]
    assert m[1]["epss"] == 0.6 and "EPSS 0.600" in m[1]["exploit_class_reason"]


def test_record_validation_keeps_only_valid_probabilities():
    assert _rec(1, 0.5)["epss"] == 0.5
    assert _rec(1, 1.7)["epss"] is None and _rec(1, "x")["epss"] is None


def test_priority_counts_epss_and_classes_set_a_floor():
    s0, _, _ = priority("Medium", "internal", "Unassigned")
    s1, _, f1 = priority("Medium", "internal", "Unassigned", epss=0.4, epss_percentile=0.97)
    assert s1 > s0 and any(x["name"].startswith("exploit prediction") and "97th percentile" in x["value"] for x in f1)
    from app.audit_service import apply_priority
    from app.models import DeviceSummary
    d = DeviceSummary(filename="x", vendor="Cisco ASA", hostname="x")
    d.vulnerabilities = [{"severity": "Medium", "status": "potentially_affected", "kev": True, "epss": 0.01, "epss_percentile": 0.5,
                          "exploit_class": "Critical"}]
    apply_priority(d)
    assert d.vulnerabilities[0]["priority_band"] == "P1"


def test_epss_survives_signed_bundle_import():
    recs = [dict(_rec(1, 0.42), epss_percentile=0.97)]
    pem, pub, kid = intel.generate_keypair()
    blob = intel.sign_bundle(pem, {"bundle_version": "t250"}, {"data/vulnerabilities.jsonl": "\n".join(json.dumps(r) for r in recs).encode()})
    loaded = intel.verify_bundle(blob, {kid: pub}).records
    m, _ = intel.match_device("Cisco ASA", {"os_version": "9.16(4)"}, "", loaded, {})
    assert m[0]["epss"] == 0.42 and m[0]["epss_percentile"] == 0.97 and m[0]["exploit_class"] == "High"
