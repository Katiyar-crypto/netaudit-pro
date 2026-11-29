"""v2.1: Cisco ASA, Cisco NX-OS, Juniper Junos, Palo Alto PAN-OS and Arista EOS rule packs."""
import json
import re
from pathlib import Path

import pytest

from app.assessment import locate_evidence, mask_reused_secrets, rule_outcomes, run_rules
from app.parser import detect_platform, parse_config
from app.redaction import redact_config
from app.rules import audit_config

VENDORS = Path(__file__).parent / "fixtures" / "vendors"


def load(name):
    raw = (VENDORS / name).read_text()
    return raw, parse_config(raw, name)


def fired(name):
    raw, cfg = load(name)
    return {f.rule_id for f in audit_config(cfg, run_rules(cfg).findings)}


# Every rule is listed explicitly: each must fire on the insecure configuration (or on the targeted snippet below).
INSECURE = {
    "asa-insecure.txt": ["ASA-001", "ASA-002", "ASA-003", "ASA-004", "ASA-005", "ASA-006", "ASA-007", "ASA-008", "ASA-010",
                         "ASA-011", "ASA-012", "ASA-013", "ASA-014", "ASA-015", "ASA-016", "ASA-017", "ASA-018", "ASA-019",
                         "ASA-020", "ASA-021", "ASA-022", "ASA-023"],
    "nxos-insecure.txt": ["NXOS-001", "NXOS-002", "NXOS-003", "NXOS-004", "NXOS-005", "NXOS-007", "NXOS-008", "NXOS-009",
                          "NXOS-010", "NXOS-011", "NXOS-012", "NXOS-013", "NXOS-014", "NXOS-015", "NXOS-016", "NXOS-017",
                          "NXOS-018", "NXOS-019"],
    "junos-insecure.conf": ["JUNOS-001", "JUNOS-002", "JUNOS-003", "JUNOS-004", "JUNOS-005", "JUNOS-006", "JUNOS-007", "JUNOS-008",
                            "JUNOS-010", "JUNOS-011", "JUNOS-012", "JUNOS-013", "JUNOS-014", "JUNOS-015", "JUNOS-016", "JUNOS-017",
                            "JUNOS-018", "JUNOS-019", "JUNOS-020", "JUNOS-021", "JUNOS-022"],
    "panos-insecure.xml": ["PANOS-001", "PANOS-002", "PANOS-003", "PANOS-004", "PANOS-005", "PANOS-006", "PANOS-007", "PANOS-008",
                           "PANOS-009", "PANOS-010", "PANOS-012", "PANOS-013", "PANOS-014", "PANOS-015", "PANOS-016", "PANOS-017",
                           "PANOS-018"],
    "eos-insecure.txt": ["EOS-001", "EOS-002", "EOS-003", "EOS-004", "EOS-005", "EOS-006", "EOS-008", "EOS-009", "EOS-010",
                         "EOS-011", "EOS-012", "EOS-013", "EOS-014", "EOS-015"],
}
TARGETED = [   # (vendor sample, rule): rules whose failure condition the insecure files do not contain
    ("ASA Version 9.18(4)\nhostname a\nlogging enable\n", "ASA-009"),
    ("version 9.3(10)\nfeature ssh\nhostname n\n", "NXOS-006"),
    ("set version 23.4R1\nset system host-name j\nset system services ssh root-login deny\n", "JUNOS-009"),
    ("set deviceconfig system hostname p\nset deviceconfig system permitted-ip 10.0.0.0/8\n", "PANOS-011"),
    ("! device: s (DCS-7050, EOS-4.31.2F)\nhostname s\nntp server 10.0.0.1\n", "EOS-007"),
]


@pytest.mark.parametrize("name", sorted(INSECURE))
def test_insecure_configuration_fires_every_listed_rule_and_nothing_from_other_platforms(name):
    got = fired(name)
    assert set(INSECURE[name]) <= got, sorted(set(INSECURE[name]) - got)
    prefix = INSECURE[name][0].split("-")[0]
    assert all(r.startswith(prefix + "-") for r in got), got


@pytest.mark.parametrize("text,rule", TARGETED)
def test_targeted_failure_conditions(text, rule):
    cfg = parse_config(text, "t.txt")
    assert rule in {f.rule_id for f in run_rules(cfg).findings}


@pytest.mark.parametrize("name", ["asa-hardened.txt", "nxos-hardened.txt", "junos-hardened.set", "panos-hardened.set", "eos-hardened.txt"])
def test_hardened_configuration_has_no_findings(name):
    assert fired(name) == set()


@pytest.mark.parametrize("text,vendor", [
    ("set version 21.4R3\nset system host-name j\nset system services ssh\nset interfaces ge-0/0/0 unit 0 family inet address 1.1.1.1/30\n", "Juniper Junos"),
    ('<?xml version="1.0"?>\n<config version="10.2.0"><devices><entry name="localhost.localdomain"><deviceconfig/></entry></devices></config>', "Palo Alto PAN-OS"),
    ("set deviceconfig system hostname pa\nset rulebase security rules A action allow\n", "Palo Alto PAN-OS"),
])
def test_new_platform_detection(text, vendor):
    assert detect_platform(text, "x.txt")[0] == vendor


def test_junos_hierarchical_and_set_forms_agree_and_keep_source_lines():
    from app.packs.base import junos_statements
    tree = "system {\n    services {\n        ssh {\n            protocol-version [ v1 v2 ];\n        }\n        inactive: telnet;\n    }\n}\n"
    got = junos_statements(tree)
    assert got == [("set system services ssh protocol-version v1", 4), ("set system services ssh protocol-version v2", 4)]
    flat = "set system services ssh protocol-version v1\nset system services telnet\nset system host-name a\ndeactivate system services telnet\n"
    assert [t for t, _ in junos_statements(flat)] == ["set system services ssh protocol-version v1", "set system host-name a"]
    raw, cfg = load("junos-insecure.conf")
    run = run_rules(cfg)
    f = next(x for x in run.findings if x.rule_id == "JUNOS-001")
    assert raw.split("\n")[f.evidence_lines[0] - 1].strip() == "telnet;"


def test_panos_xml_statements_lines_and_entity_protection():
    from app.packs.base import panos_statements
    raw, cfg = load("panos-insecure.xml")
    stmts = dict(panos_statements(raw))
    assert stmts["set deviceconfig system service disable-telnet no"] == raw.split("\n").index("            <disable-telnet>no</disable-telnet>") + 1
    assert "set vsys vsys1 rulebase security rules ANY-ANY action allow" in stmts
    assert "set deviceconfig system ntp-servers primary-ntp-server authentication-type none" in stmts
    xxe = '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY x SYSTEM "file:///etc/passwd">]><config version="10.2.0"><devices><entry name="l"><deviceconfig><system><hostname>&x;</hostname></system></deviceconfig></entry></devices></config>'
    cfg = parse_config(xxe, "evil.xml")
    run = run_rules(cfg)
    assert cfg.vendor == "Palo Alto PAN-OS" and run.errors and not run.findings
    outcomes = rule_outcomes(cfg, [], [], run.errors, None, True)
    assert {o["outcome"] for o in outcomes} == {"ERROR"}
    assert "root:" not in json.dumps(outcomes)


SECRETS = ["Sup3rSecret", "SnmpPubl1c", "Publ1cRO", "PaloPubl1c", "Backup123", "VpnSharedK3y", "PublicRO", "$sha512$5000$abc",
           "$6$abcdefgh$ijk", "$1$abcdefgh", "$5$KJHGF", "0x1234567890abcdef", "$6$rootroot", "$5$abcdefgh", "$9$abc"]


@pytest.mark.parametrize("name", sorted(p.name for p in VENDORS.iterdir()))
def test_no_secret_reaches_findings_documentation_or_the_redacted_file(name):
    from app.config_doc import document
    raw, cfg = load(name)
    findings = audit_config(cfg, run_rules(cfg).findings)
    mask_reused_secrets(raw, findings)
    blob = json.dumps([f.model_dump() for f in findings]) + json.dumps(document(cfg)) + "\n".join(redact_config(raw))
    assert not [s for s in SECRETS if s in blob]


def test_redaction_keeps_policy_words_that_follow_password():
    from app.redaction import redact_line
    assert redact_line("no password strength-check") == "no password strength-check"
    assert redact_line("set system login password minimum-length 12") == "set system login password minimum-length 12"
    assert redact_line("username a password 0 Backup123 role x").count("Backup123") == 0
    assert "$6$" not in redact_line("username admin secret sha512 $6$abc$def")


def test_evidence_line_numbers_point_at_the_evidence():
    for name in INSECURE:
        raw, cfg = load(name)
        findings = run_rules(cfg).findings
        locate_evidence(raw, findings)
        src = raw.split("\n")
        for f in findings:
            for ev, line in zip(f.evidence, f.evidence_lines):
                if line:
                    assert src[line - 1].strip(), (name, f.rule_id, ev)


def test_outcomes_cover_every_rule_with_not_applicable_for_absent_features():
    raw, cfg = load("asa-hardened.txt")
    run = run_rules(cfg)
    out = {o["rule_id"]: o["outcome"] for o in rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True)}
    from app.packs import pack_for
    assert set(out) == {r.id for r in pack_for(cfg.vendor).rules}
    assert out["ASA-021"] == "NOT_APPLICABLE" and out["ASA-001"] == "PASS" and out["ASA-020"] in ("PASS", "MANUAL_REVIEW")


def test_remediation_scripts_use_each_platform_workflow():
    from app.remediation import advice, script
    for name, vendor_marks in (("junos-insecure.conf", ["configure private", "commit confirmed 10", "# JUNOS-001"]),
                               ("panos-insecure.xml", ["configure", "commit", "set deviceconfig system service disable-telnet yes"]),
                               ("asa-insecure.txt", ["configure terminal", "ssh version 2", "! REVIEW no telnet 10.10.0.0 255.255.255.0 inside"]),
                               ("nxos-insecure.txt", ["no feature bash-shell"]), ("eos-insecure.txt", ["   no protocol http"])):
        raw, cfg = load(name)
        findings = run_rules(cfg).findings
        for f in findings:
            f.remediation = advice(f)
        text = script(cfg.hostname, cfg.vendor, findings, "2026-11-25", "2.1.0")
        for mark in vendor_marks:
            assert mark in text, (name, mark)


def test_configuration_documentation_for_new_platforms():
    from app.config_doc import document
    for name, key in (("asa-insecure.txt", "interfaces"), ("nxos-insecure.txt", "interfaces"), ("junos-insecure.conf", "interfaces"),
                      ("panos-insecure.xml", "services"), ("eos-insecure.txt", "users")):
        raw, cfg = load(name)
        doc = document(cfg)
        assert doc.get(key), (name, doc.keys())
    raw, cfg = load("junos-insecure.conf")
    users = {u["name"]: u for u in document(cfg)["users"]}
    assert users["netops"]["credential"] == "SHA-512 hash" and users["netops"]["privilege"] == "super-user"


def test_audit_api_assesses_all_new_platforms():
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    files = [("files", (n, (VENDORS / n).read_bytes())) for n in sorted(INSECURE)]
    audit = client.post("/api/audits", files=files).json()
    by_vendor = {d["vendor"]: d for d in audit["files"]}
    assert set(by_vendor) == {"Cisco ASA", "Cisco NX-OS", "Juniper Junos", "Palo Alto PAN-OS", "Arista EOS"}
    for d in audit["files"]:
        assert d["findings"] and d["rule_results"] and d["coverage"] and d["config_doc"]
        assert all(f["remediation"] and f["remediation"]["commands"] for f in d["findings"]), d["vendor"]
    html = client.get(f"/api/audits/{audit['audit_id']}/report")
    assert html.status_code == 200 and "Juniper Junos" in html.text and "PANOS-004" in html.text
    rules = {r["rule_id"]: r for r in client.get("/api/rules").json()["rules"]}
    assert rules["JUNOS-001"]["title"] == "Telnet service enabled" and rules["JUNOS-001"]["remediation_template"]


# ------------------------------------------------------------------ vulnerability matching for the new platforms
def test_versions_of_new_platforms_are_read_and_normalised():
    from app import intel
    for name, family, version in (("asa-insecure.txt", "asa", "9.16.4.19"), ("nxos-insecure.txt", "nx-os", "9.3(10)"),
                                  ("junos-insecure.conf", "junos", "21.4r3-s5"), ("eos-insecure.txt", "eos", "4.28.3m")):
        raw, cfg = load(name)
        assert intel.device_os(cfg.vendor, cfg.metadata["device_facts"])[:2] == (family, version), name
    raw, cfg = load("panos-insecure.xml")
    fam, ver, note = intel.device_os(cfg.vendor, cfg.metadata["device_facts"])
    assert fam == "pan-os" and ver is None and "show system info" in note       # hotfix level unknown from the XML alone
    cfg = parse_config(raw + "\nsw-version: 10.2.4-h4\n", "pa.xml")
    assert intel.device_os(cfg.vendor, cfg.metadata["device_facts"])[1] == "10.2.4-h4"
    k = lambda v: intel.version_key("junos", v)
    assert k("21.4") < k("21.4R3") < k("21.4R3-S4") < k("21.4R3-S5") < k("21.4R4") < k("22.1R1")
    p = lambda v: intel.version_key("pan-os", v)
    assert p("10.2.4") < p("10.2.4-h4") < p("10.2.4-h16") < p("10.2.5") < p("11.0.0")


def test_builder_reads_cpe_update_fields_and_vendor_ranges_for_new_platforms():
    from app import intel_builder
    cve = {"id": "CVE-2099-0400", "descriptions": [{"lang": "en", "value": "An issue in the GlobalProtect feature of Palo Alto Networks PAN-OS allows RCE. More text."}],
           "configurations": [{"nodes": [{"cpeMatch": [
               {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.4:h4:*:*:*:*:*:*"},
               {"vulnerable": True, "criteria": "cpe:2.3:o:juniper:junos:21.4:r3-s4:*:*:*:*:*:*"},
               {"vulnerable": True, "criteria": "cpe:2.3:a:cisco:adaptive_security_appliance_software:9.16.4.19:*:*:*:*:*:*:*"}]}]}],
           "affected": [{"affectedData": [
               {"vendor": "Juniper Networks", "product": "Junos OS", "versions": [{"version": "22.1", "lessThan": "22.1R3-S2", "status": "affected"}]},
               {"vendor": "Arista Networks", "product": "EOS", "versions": [{"version": "4.28.0", "lessThanOrEqual": "4.28.5M", "status": "affected"}]}]}]}
    rec = intel_builder.record_from_cve(cve, {"pan-os", "junos", "asa", "eos"})
    aff = {a["os_family"]: a for a in rec["affected"]}
    assert aff["pan-os"]["versions"] == ["10.2.4-h4"] and aff["asa"]["versions"] == ["9.16.4.19"]
    assert aff["junos"]["versions"] == ["21.4r3-s4"] and aff["junos"]["ranges"] == [{"start": "22.1", "start_inclusive": True, "end": "22.1R3-S2", "end_inclusive": False}]
    assert aff["eos"]["ranges"][0]["end_inclusive"] is True
    assert rec["prerequisites"] == ["panos.globalprotect_enabled"]


def test_prerequisites_use_each_platform_syntax():
    from app import intel
    rec = intel.validate_record({"id": "CVE-2099-0500", "affected": [{"os_family": "asa", "versions": ["9.16.4.19"], "ranges": []}],
                                 "prerequisites": ["cisco.web_ui_enabled"]})
    raw, cfg = load("asa-insecure.txt")
    hit, _ = intel.match_device(cfg.vendor, cfg.metadata["device_facts"], raw, [rec], {})
    assert hit[0]["status"] == "affected"                         # 'http server enable' is the ASA web server, not 'ip http server'
    hit, _ = intel.match_device(cfg.vendor, cfg.metadata["device_facts"], raw.replace("http server enable", ""), [rec], {})
    assert hit[0]["status"] == "not_affected"
    gp = intel.validate_record({"id": "CVE-2099-0600", "affected": [{"os_family": "pan-os", "versions": [], "ranges": [{"end": "10.2.9-h1", "end_inclusive": False}]}],
                                "prerequisites": ["panos.globalprotect_enabled", "cisco.snmp_enabled"]})
    facts = {"os_version": "10.2.4-h4"}
    assert intel.match_device("Palo Alto PAN-OS", facts, "set deviceconfig system hostname x", [gp], {})[0][0]["status"] == "not_affected"
    on = intel.match_device("Palo Alto PAN-OS", facts, "<global-protect-gateway><entry name='GW'/></global-protect-gateway>", [gp], {})[0][0]
    assert on["status"] == "affected" and [p["id"] for p in on["prerequisites"]] == ["panos.globalprotect_enabled"]
    assert intel.match_device("Palo Alto PAN-OS", {"os_version": "10.2.12-h2"}, "", [gp], {})[0] == []


def test_coverage_statement_is_current():
    from app.coverage_statement import build
    doc = (Path(__file__).resolve().parents[2] / "docs" / "COVERAGE.md").read_text()
    assert doc == build(), "regenerate with: python -m app.coverage_statement > ../docs/COVERAGE.md"
    for platform in ("Cisco ASA", "Cisco NX-OS", "Juniper Junos", "Palo Alto PAN-OS", "Arista EOS", "Fortinet FortiGate", "Cisco IOS"):
        assert f"| {platform} |" in doc
