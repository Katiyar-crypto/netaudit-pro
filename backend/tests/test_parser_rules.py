
from app.parser import parse_config
from app.rules import audit_config

def test_cisco_telnet_detected():
    cfg = parse_config("hostname EDGE1\nline vty 0 4\n transport input telnet\n", "edge.cfg")
    findings = audit_config(cfg)
    assert any(f.rule_id == "CISCO-001" for f in findings)

def test_fortigate_http_admin_detected():
    cfg = parse_config('config system interface\n edit "port1"\n set allowaccess ping http https\n next\nend\n', "backup.conf")
    findings = audit_config(cfg)
    assert any(f.rule_id == "FGT-001" for f in findings)


def test_fortigate_broad_policy_is_detected_per_policy():
    sample = """
config firewall policy
    edit 12
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set action accept
        set schedule "always"
        set logtraffic disable
    next
end
"""
    cfg = parse_config(sample, "fg.conf")
    findings = audit_config(cfg)
    ids = {f.rule_id for f in findings}
    assert "FGT-003" in ids
    assert "FGT-007" in ids
    assert "FGT-008" in ids

def test_fortigate_separate_policies_do_not_combine_all_fields():
    sample = """
config firewall policy
    edit 1
        set srcaddr "all"
        set dstaddr "LAN"
        set service "HTTPS"
        set action accept
    next
    edit 2
        set srcaddr "STAFF"
        set dstaddr "all"
        set service "SSH"
        set action accept
    next
end
"""
    cfg = parse_config(sample, "fg.conf")
    findings = audit_config(cfg)
    assert not any(f.rule_id == "FGT-003" for f in findings)


def test_fortigate_duplicate_policy_detected():
    sample = """
config firewall policy
 edit 1
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "LAN"
  set dstaddr "SERVER"
  set service "HTTPS"
  set schedule "always"
  set action accept
 next
 edit 2
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "LAN"
  set dstaddr "SERVER"
  set service "HTTPS"
  set schedule "always"
  set action accept
 next
end
"""
    findings = audit_config(parse_config(sample, "fortigate.conf"))
    assert any(f.rule_id == "FGT-009" for f in findings)

def test_fortigate_prior_all_policy_potentially_shadows_specific_policy():
    sample = """
config firewall policy
 edit 1
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "all"
  set dstaddr "all"
  set service "all"
  set schedule "always"
  set action accept
 next
 edit 2
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "LAN"
  set dstaddr "APP"
  set service "HTTPS"
  set schedule "always"
  set action deny
 next
end
"""
    findings = audit_config(parse_config(sample, "fortigate.conf"))
    assert any(f.rule_id == "FGT-010" for f in findings)

def test_fortigate_object_not_used_in_parsed_policies_is_informational():
    sample = """
config firewall address
 edit "LAN"
  set subnet 10.0.0.0 255.255.255.0
 next
 edit "OLD-NET"
  set subnet 10.9.0.0 255.255.255.0
 next
end
config firewall policy
 edit 1
  set srcaddr "LAN"
  set dstaddr "all"
  set service "HTTPS"
 next
end
"""
    findings = audit_config(parse_config(sample, "fortigate.conf"))
    unused = [f for f in findings if f.rule_id == "FGT-011"]
    assert len(unused) == 1
    assert "OLD-NET" in " ".join(unused[0].evidence)

def test_fortigate_different_policies_are_not_duplicate_when_action_differs():
    sample = """
config firewall policy
 edit 1
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "LAN"
  set dstaddr "APP"
  set service "HTTPS"
  set schedule "always"
  set action accept
 next
 edit 2
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "LAN"
  set dstaddr "APP"
  set service "HTTPS"
  set schedule "always"
  set action deny
 next
end
"""
    findings = audit_config(parse_config(sample, "fortigate.conf"))
    assert not any(f.rule_id == "FGT-009" for f in findings)


def test_fortigate_nested_groups_resolve_transitively():
    sample = """
config firewall address
 edit "HOST-A"
  set subnet 10.1.1.1 255.255.255.255
 next
 edit "HOST-B"
  set subnet 10.1.1.2 255.255.255.255
 next
end
config firewall addrgrp
 edit "INNER"
  set member "HOST-A" "HOST-B"
 next
 edit "OUTER"
  set member "INNER"
 next
end
config firewall policy
 edit 1
  set srcaddr "OUTER"
  set dstaddr "all"
  set service "HTTPS"
 next
end
"""
    cfg = parse_config(sample, "fortigate.conf")
    findings = audit_config(cfg)
    assert not any(f.rule_id == "FGT-011" and "HOST-A" in " ".join(f.evidence) for f in findings)
    assert cfg.metadata["object_relationship_summary"]["referenced_objects"] == 4

def test_fortigate_dangling_group_member_detected():
    sample = """
config firewall addrgrp
 edit "APP-GROUP"
  set member "APP-SERVER" "MISSING-HOST"
 next
end
config firewall policy
 edit 1
  set srcaddr "APP-GROUP"
  set dstaddr "all"
  set service "HTTPS"
 next
end
"""
    findings = audit_config(parse_config(sample, "fortigate.conf"))
    assert any(f.rule_id == "FGT-012" and "MISSING-HOST" in " ".join(f.evidence) for f in findings)

def test_fortigate_vip_group_and_vip_objects_are_parsed():
    sample = """
config firewall vip
 edit "WEB-VIP"
  set extip 203.0.113.10
  set mappedip "10.0.0.10"
 next
end
config firewall vipgrp
 edit "PUBLIC-SERVERS"
  set member "WEB-VIP"
 next
end
"""
    cfg = parse_config(sample, "fortigate.conf")
    types = {o["name"]: o["type"] for o in cfg.metadata["firewall_objects"]}
    assert types["WEB-VIP"] == "vip"
    assert types["PUBLIC-SERVERS"] == "vip-group"


def test_fortigate_circular_group_membership_detected():
    sample = """
config firewall addrgrp
 edit "GROUP-A"
  set member "GROUP-B"
 next
 edit "GROUP-B"
  set member "GROUP-A"
 next
end
"""
    findings = audit_config(parse_config(sample, "fortigate.conf"))
    assert any(f.rule_id == "FGT-013" for f in findings)


def test_cisco_named_acl_duplicate_and_binding_analysis():
    sample = """
hostname CORE1
ip access-list extended EDGE-IN
 10 permit ip any any
 20 permit tcp host 10.0.0.5 host 10.0.0.8 eq 443
 30 permit tcp host 10.0.0.5 host 10.0.0.8 eq 443
!
interface GigabitEthernet0/1
 ip access-group EDGE-IN in
!
"""
    cfg = parse_config(sample, "cisco.cfg")
    findings = audit_config(cfg)
    ids = {f.rule_id for f in findings}
    assert "CISCO-011" in ids
    assert "CISCO-012" in ids

def test_cisco_aaa_and_enable_secret_checks():
    sample = """
hostname CORE2
aaa new-model
username admin privilege 15 secret 9 HASHED
enable password legacy-value
"""
    findings = audit_config(parse_config(sample, "cisco.cfg"))
    ids = {f.rule_id for f in findings}
    assert "CISCO-016" in ids
    assert "CISCO-018" in ids
    assert "CISCO-017" in ids

def test_cisco_undefined_acl_binding():
    sample = """
hostname EDGE2
interface GigabitEthernet0/2
 ip access-group MISSING-ACL in
!
"""
    findings = audit_config(parse_config(sample, "cisco.cfg"))
    assert any(f.rule_id == "CISCO-014" for f in findings)

def test_cisco_routing_authentication_checks():
    sample = """
hostname ROUTER1
router ospf 10
 network 10.0.0.0 0.0.0.255 area 0
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
router eigrp 100
 network 10.1.0.0
"""
    findings = audit_config(parse_config(sample, "cisco.cfg"))
    ids = {f.rule_id for f in findings}
    assert "CISCO-019" in ids
    assert "CISCO-020" in ids
    assert "CISCO-021" in ids


def test_compliance_mapping_and_risk_score():
    from app.compliance import attach_compliance_refs, score_findings, compliance_counts
    cfg = parse_config("hostname EDGE1\nline vty 0 4\n transport input telnet\n", "edge.cfg")
    findings = attach_compliance_refs(audit_config(cfg))
    telnet = next(f for f in findings if f.rule_id == "CISCO-001")
    assert telnet.compliance_refs["NIST CSF 2.0"]
    assert telnet.compliance_refs["ISO/IEC 27001:2022 Annex A"]
    score, level = score_findings(findings)
    assert 0 < score <= 100
    assert level in {"Low", "Moderate", "High", "Critical"}
    assert compliance_counts(findings)["NIST CSF 2.0"] > 0

def test_excel_and_pdf_reports_generate():
    from app.compliance import attach_compliance_refs, score_findings, compliance_counts
    from app.models import AuditResult, DeviceSummary
    from app.reporting import to_xlsx, to_pdf, to_csv, to_html
    cfg = parse_config("hostname EDGE1\nline vty 0 4\n transport input telnet\n", "edge.cfg")
    findings = attach_compliance_refs(audit_config(cfg))
    from app.coverage import assess_device_coverage, summarize_coverage
    score, level = score_findings(findings)
    device = DeviceSummary(filename="edge.cfg", vendor=cfg.vendor, hostname=cfg.hostname,
                           findings=findings, lines_parsed=len(cfg.lines), risk_score=score, risk_level=level,
                           coverage=assess_device_coverage(cfg, findings))
    audit = AuditResult(audit_id="test-audit", created_at="2026-11-23T00:00:00+00:00",
                        files=[device], total_findings=len(findings), severity_counts={"High":1},
                        risk_score=score, risk_level=level, compliance_summary=compliance_counts(findings),
                        coverage_summary=summarize_coverage([device]))
    assert to_xlsx(audit)[:2] == b"PK"
    assert to_pdf(audit).startswith(b"%PDF")
    assert "Compliance References" in to_csv(audit)
    report_html = to_html(audit)
    assert "Framework reference summary" in report_html
    assert 'id="summary"' in report_html
    assert 'id="findings"' in report_html
    assert "Severity classification" in report_html
    assert 'id="coverage"' in report_html
    assert "control register" in report_html
    from openpyxl import load_workbook
    import io
    workbook = load_workbook(io.BytesIO(to_xlsx(audit)), read_only=True)
    assert "Control Coverage" in workbook.sheetnames
    assert workbook["Control Coverage"].max_row > 1


def test_device_facts_extract_cisco_version_model_and_serial():
    sample = """
Cisco IOS Software, C9300 Software (CAT9K_IOSXE), Version 17.09.04
hostname CORE-SW1
cisco C9300-48P (X86) processor
Processor board ID FOC1234ABCD
"""
    cfg = parse_config(sample, "cisco.cfg")
    facts = cfg.metadata["device_facts"]
    assert facts["hostname"] == "CORE-SW1"
    assert facts["os_version"] == "17.09.04"
    assert facts["model"] == "C9300-48P"
    assert facts["serial_number"] == "FOC1234ABCD"
    assert len(facts["config_sha256"]) == 64

def test_device_facts_extract_fortigate_version_and_serial():
    sample = """
#config-version=FGT60F-7.2.8-FW-build1639
#serial-number=FGT60FTK00000000
config system global
 set hostname BRANCH-FW
end
"""
    cfg = parse_config(sample, "fortigate.conf")
    facts = cfg.metadata["device_facts"]
    assert facts["hostname"] == "BRANCH-FW"
    assert facts["os_version"] == "7.2.8"
    assert facts["serial_number"] == "FGT60FTK00000000"

def test_configuration_comparison_redacts_secrets_and_finds_rule_delta():
    from app.comparison import compare_configs
    baseline = "hostname EDGE1\nline vty 0 4\n transport input ssh\nusername admin secret 9 OLDHASH\n"
    current = "hostname EDGE1\nline vty 0 4\n transport input telnet\nusername admin secret 9 NEWHASH\n"
    result = compare_configs(baseline, current, "old.cfg", "new.cfg")
    assert result["vendor"] == "Cisco IOS"
    assert "CISCO-001" in result["new_finding_rule_ids"]
    assert result["lines_added"] >= 1
    diff_text = "\\n".join(result["unified_diff"])
    assert "NEWHASH" not in diff_text
    assert "OLDHASH" not in diff_text


def test_sqlite_persists_audit_and_device_history(tmp_path):
    from app.database import Database
    from app.models import AuditResult, DeviceSummary
    db1 = Database(tmp_path / "netaudit-test.db")
    device = DeviceSummary(filename="edge.cfg", vendor="Cisco IOS", hostname="EDGE1",
                           device_facts={"serial_number":"SER123","config_sha256":"abc"},
                           risk_score=12, risk_level="Low")
    audit = AuditResult(audit_id="audit-123", created_at="2026-11-23T10:00:00+00:00",
                        files=[device], total_findings=0,
                        severity_counts={"Critical":0,"High":0,"Medium":0,"Low":0,"Informational":0})
    db1.save_audit(audit)
    db2 = Database(tmp_path / "netaudit-test.db")
    assert db2.get_audit("audit-123") is not None
    inventory = db2.inventory()
    assert len(inventory) == 1
    assert inventory[0]["device_key"] == "cisco ios:ser123"
    assert inventory[0]["device_facts"]["config_sha256"] == "abc"


def test_sqlite_device_metadata_update(tmp_path):
    from app.database import Database
    from app.models import AuditResult, DeviceSummary
    db = Database(tmp_path / "metadata.db")
    audit = AuditResult(audit_id="audit-meta", created_at="2026-11-23T10:00:00+00:00",
                        files=[DeviceSummary(filename="fw.conf", vendor="FortiGate",
                                             device_facts={"serial_number":"FGT1"})],
                        total_findings=0, severity_counts={})
    db.save_audit(audit)
    assert db.update_metadata("fortigate:fgt1", "Network Team", "Mumbai DC", "Critical")
    record = db.inventory()[0]
    assert record["owner"] == "Network Team"
    assert record["location"] == "Mumbai DC"
    assert record["business_criticality"] == "Critical"


def test_benchmark_profile_evaluates_findings_and_reports_score():
    from app.benchmarks import PROFILES, evaluate_device
    from app.models import DeviceSummary, Finding
    device = DeviceSummary(filename="router.cfg", vendor="Cisco IOS",
                           findings=[Finding(rule_id="CISCO-001", title="Telnet",
                               severity="High", category="Management",
                               description="d", impact="i", recommendation="r")])
    result = evaluate_device(device)
    assert result["profile_id"] == "NETAUDIT-CISCO-IOS-BASELINE-1.0"
    assert result["failed"] == 1
    assert result["passed"] == len(PROFILES[result["profile_id"]]["controls"]) - 1
    assert result["score"] < 100


def test_unknown_vendor_has_no_false_benchmark_pass_score():
    from app.benchmarks import evaluate_device
    from app.models import DeviceSummary
    result = evaluate_device(DeviceSummary(filename="unknown.txt", vendor="Unknown"))
    assert result["score"] is None
    assert result["applicable"] == 0


def test_finding_workflow_fields_round_trip():
    from app.models import Finding, AuditResult, DeviceSummary
    finding = Finding(rule_id="CISCO-001", title="Telnet", severity="High",
                      category="Management", description="d", impact="i",
                      recommendation="r", status="Accepted Risk",
                      assigned_to="Network Team", analyst_note="Exception approved")
    audit = AuditResult(audit_id="workflow-1", created_at="2026-11-23T00:00:00Z",
                        files=[DeviceSummary(filename="r.cfg", vendor="Cisco IOS", findings=[finding])],
                        total_findings=1, severity_counts={"High":1})
    loaded = AuditResult.model_validate_json(audit.model_dump_json())
    result = loaded.files[0].findings[0]
    assert result.status == "Accepted Risk"
    assert result.assigned_to == "Network Team"
    assert result.analyst_note == "Exception approved"


def test_database_updates_persisted_finding_workflow(tmp_path):
    from app.database import Database
    from app.models import Finding, AuditResult, DeviceSummary
    db = Database(tmp_path / "workflow.db")
    finding = Finding(rule_id="FGT-001", title="Admin access", severity="High",
                      category="Management", description="d", impact="i", recommendation="r")
    audit = AuditResult(audit_id="workflow-db", created_at="2026-11-23T00:00:00Z",
                        files=[DeviceSummary(filename="fw.conf", vendor="Fortinet FortiGate",
                                             findings=[finding])],
                        total_findings=1, severity_counts={"High":1})
    db.save_audit(audit)
    finding.status = "In Progress"
    finding.assigned_to = "SOC"
    db.update_audit(audit)
    loaded = AuditResult.model_validate_json(db.get_audit("workflow-db"))
    assert loaded.files[0].findings[0].status == "In Progress"
    assert loaded.files[0].findings[0].assigned_to == "SOC"
    assert db.list_audits()[0]["audit_id"] == "workflow-db"


def test_reports_include_finding_workflow_metadata():
    from app.models import Finding, AuditResult, DeviceSummary
    from app.reporting import to_csv, to_html
    finding = Finding(rule_id="CISCO-001", title="Telnet", severity="High",
                      category="Management", description="d", impact="i",
                      recommendation="r", status="Accepted Risk",
                      assigned_to="Network Team", analyst_note="Exception documented")
    audit = AuditResult(audit_id="report-workflow", created_at="2026-11-23T00:00:00Z",
                        files=[DeviceSummary(filename="router.cfg", vendor="Cisco IOS",
                                             findings=[finding])],
                        total_findings=1, severity_counts={"High":1})
    assert "Accepted Risk" in to_csv(audit)
    assert "Network Team" in to_csv(audit)
    assert "Exception documented" in to_html(audit)


def test_custom_audit_profile_validation_and_literal_check():
    from app.profiles import validate_profile, apply_profile
    from app.parser import parse_config
    from app.models import Finding
    profile = validate_profile({
        "name":"My DMZ Profile",
        "description":"Focused custom checks",
        "config":{"enabled_rules":["CISCO-001"],
                  "severity_overrides":{"CISCO-001":"Critical"},
                  "custom_checks":[{"id":"CUSTOM-HTTP","title":"Legacy HTTP setting",
                                    "match_text":"ip http server","severity":"High"}]}
    })
    parsed = parse_config("hostname EDGE\nip http server\n", "edge.cfg")
    baseline = [Finding(rule_id="CISCO-001",title="Telnet",severity="High",
                        category="Management",description="d",impact="i",recommendation="r"),
                Finding(rule_id="CISCO-002",title="Other",severity="High",
                        category="Management",description="d",impact="i",recommendation="r")]
    result = apply_profile({"config":profile["config"]}, parsed, baseline)
    assert [x.rule_id for x in result] == ["CISCO-001","CUSTOM-HTTP"]
    assert result[0].severity == "Critical"
    assert result[1].evidence == ["ip http server"]


def test_custom_profile_rejects_regex_and_duplicate_custom_ids():
    from app.profiles import validate_profile
    import pytest
    with pytest.raises(ValueError):
        validate_profile({"name":"Bad","config":{"custom_checks":[
            {"id":"BAD","title":"Regex","match_text":".*","severity":"High"}]}})
    with pytest.raises(ValueError):
        validate_profile({"name":"Bad","config":{"custom_checks":[
            {"id":"CUSTOM-X","title":"One","match_text":"a"},
            {"id":"CUSTOM-X","title":"Two","match_text":"b"}]}})


def test_sqlite_profile_crud_persistence(tmp_path):
    from app.database import Database
    db=Database(tmp_path/"profiles.db")
    config={"enabled_rules":["CISCO-001"],"severity_overrides":{"CISCO-001":"Critical"},"custom_checks":[]}
    db.save_profile("custom-123","Production Custom","Description",config,False)
    assert db.get_profile("custom-123")["config"]["severity_overrides"]["CISCO-001"] == "Critical"
    assert db.list_profiles()[0]["profile_id"] == "custom-123"
    assert db.delete_profile("custom-123")
    assert db.get_profile("custom-123") is None


def test_profile_can_disable_every_builtin_rule_without_reenabling_all():
    from app.profiles import apply_profile
    from app.parser import parse_config
    from app.models import Finding
    parsed=parse_config("hostname EDGE\n", "edge.cfg")
    baseline=[Finding(rule_id="CISCO-001",title="Telnet",severity="High",
                      category="Management",description="d",impact="i",recommendation="r")]
    result=apply_profile({"config":{"all_rules":False,"enabled_rules":[],
                                    "severity_overrides":{},"custom_checks":[]}},parsed,baseline)
    assert result == []


def test_benchmark_score_excludes_controls_disabled_by_profile():
    from app.benchmarks import evaluate_device
    from app.models import DeviceSummary
    device=DeviceSummary(filename="edge.cfg",vendor="Cisco IOS")
    result=evaluate_device(device,enabled_rules=[],all_rules=False)
    assert result["applicable"] == 0
    assert result["score"] is None
    assert result["not_assessed"] > 0


def test_cisco_numeric_acls_are_not_reported_as_unused_named_acls():
    sample = """
hostname EDGE1
ip access-list standard 10
 permit 10.1.1.0 0.0.0.255
ip access-list standard NTP-FILTER
 permit 10.1.1.1
ntp access-group peer NTP-FILTER
ip access-list standard UNUSED-ACL
 permit 10.2.2.2
"""
    findings = audit_config(parse_config(sample, "edge.cfg"))
    acl_findings = [f for f in findings if f.rule_id == "CISCO-013"]
    # v1.6.1: the full reference index makes numbered ACLs safe to report; referenced ACLs never are.
    assert "ACL: 10 " in " ".join(acl_findings[0].evidence)
    assert all("NTP-FILTER" not in " ".join(f.evidence) for f in acl_findings)
    assert not any("NTP-FILTER" in " ".join(f.evidence) for f in acl_findings)
    assert len(acl_findings) == 1
    assert "UNUSED-ACL" in " ".join(acl_findings[0].evidence)


def test_cisco_extended_system_and_management_controls():
    sample = """
hostname EDGE1
ip source-route
service tcp-small-servers
ip bootp server
ip ssh version 1
ip ssh time-out 120
ip ssh authentication-retries 8
ip http secure-server
line vty 0 4
 password 7 ABCD
 exec-timeout 30 0
 transport input all
!
line con 0
 exec-timeout 0 0
"""
    findings = audit_config(parse_config(sample, "edge.cfg"))
    ids = {f.rule_id for f in findings}
    assert {"CISCO-022", "CISCO-023", "CISCO-024", "CISCO-025", "CISCO-026",
            "CISCO-027", "CISCO-028", "CISCO-029"} <= ids


def test_cisco_extended_snmp_ntp_logging_and_layer2_controls():
    sample = """
hostname CORE1
snmp-server community monitor RW
snmp-server group NMS v3 auth
snmp-server view FULL iso included
ntp server 192.0.2.10
logging host 192.0.2.20
logging console debugging
interface GigabitEthernet1/0/1
 ip proxy-arp
 ip redirects
 ip directed-broadcast
 switchport mode trunk
 switchport trunk native vlan 1
 switchport trunk allowed vlan all
!
interface GigabitEthernet1/0/2
 switchport mode dynamic desirable
!
lldp run
spanning-tree portfast default
vtp version 2
interface GigabitEthernet1/0/3
 switchport mode access
"""
    findings = audit_config(parse_config(sample, "switch.cfg"))
    ids = {f.rule_id for f in findings}
    assert {"CISCO-033", "CISCO-034", "CISCO-035", "CISCO-036", "CISCO-037",
            "CISCO-038", "CISCO-039", "CISCO-040", "CISCO-042", "CISCO-043",
            "CISCO-044", "CISCO-045", "CISCO-046", "CISCO-047", "CISCO-048",
            "CISCO-049", "CISCO-050", "CISCO-051"} <= ids


def test_cisco_coverage_matrix_never_marks_unimplemented_stig_or_cve_as_pass():
    from app.coverage import assess_device_coverage, summarize_coverage
    from app.models import DeviceSummary
    cfg = parse_config("hostname EDGE1\nline vty 0 4\n transport input ssh\n", "edge.cfg")
    findings = audit_config(cfg)
    coverage = assess_device_coverage(cfg, findings)
    stig = next(x for x in coverage if x["control_id"] == "STIG-001")
    cve = next(x for x in coverage if x["control_id"] == "CVE-001")
    assert stig["status"] == "Not Assessed"
    assert cve["status"] == "Not Assessed"
    device = DeviceSummary(filename="edge.cfg", vendor=cfg.vendor, findings=findings, coverage=coverage)
    summary = summarize_coverage([device])
    assert summary["counts"]["Not Assessed"] >= 2
    assert summary["counts"]["Pass"] + summary["counts"]["Fail"] < summary["total_controls"]


def test_eigrp_authentication_configured_on_interfaces_is_not_false_positive():
    sample = """
hostname EDGE1
router eigrp 500
 network 10.0.0.0
!
interface GigabitEthernet0/0
 ip authentication mode eigrp 500 md5
 ip authentication key-chain eigrp 500 EIGRP-KEYS
!
"""
    findings = audit_config(parse_config(sample, "edge.cfg"))
    assert not any(f.rule_id == "CISCO-021" for f in findings)


def test_coverage_matrix_respects_disabled_profile_rules():
    from app.coverage import assess_device_coverage
    cfg = parse_config("hostname EDGE1\nline vty 0 4\n transport input ssh\n", "edge.cfg")
    coverage = assess_device_coverage(cfg, [], enabled_rules=["CISCO-002"], all_rules=False)
    telnet = next(x for x in coverage if x["control_id"] == "ADMIN-001")
    banner = next(x for x in coverage if x["control_id"] == "BANNER-001")
    assert telnet["status"] == "Not Assessed"
    assert "disabled" in telnet["reason"]
    assert banner["status"] == "Not Assessed"


def test_coverage_catalog_api_exposes_all_registered_controls():
    from app.main import get_coverage_catalog
    catalog = get_coverage_catalog()
    cisco = [x for x in catalog["controls"] if x["vendor"] == "Cisco IOS"]
    fortigate = [x for x in catalog["controls"] if x["vendor"] == "Fortinet FortiGate"]
    from app.profiles import BUILTIN_RULES
    assert len(cisco) == 101                 # v2.4 adds CISCO-085..087
    mapped = {x["rule_id"] for x in catalog["controls"] if x["rule_id"]}
    assert not [r for r in BUILTIN_RULES if r not in mapped], "every built-in rule must have a coverage control"
    assert len(fortigate) >= 25 and all(x["control_id"].startswith(("FGT-", "STIG-", "CVE-", "PSIRT-")) for x in fortigate)
    assert any(x["control_id"] == "STIG-001" and x["implementation"] == "not_assessed"
               for x in catalog["controls"])
    assert any(x["control_id"] == "ADMIN-010" and x["rule_id"] == "CISCO-055"
               for x in catalog["controls"])


def test_builtin_profiles_include_extended_cisco_controls():
    from app.profiles import BUILTINS, BUILTIN_RULES
    assert all(f"CISCO-{n:03d}" in BUILTIN_RULES for n in range(22,57))
    for profile in BUILTINS:
        if profile["profile_id"] != "default":
            enabled = set(profile["config"]["enabled_rules"])
            assert {"CISCO-022", "CISCO-055", "CISCO-056"} <= enabled


def test_bgp_authentication_checks_each_neighbor_not_just_any_password():
    sample = """
hostname EDGE1
router bgp 65001
 neighbor 192.0.2.1 remote-as 65002
 neighbor 192.0.2.1 password 7 REDACTED
 neighbor 192.0.2.2 remote-as 65003
"""
    findings = audit_config(parse_config(sample, "edge.cfg"))
    bgp = next(f for f in findings if f.rule_id == "CISCO-020")
    assert any("192.0.2.2" in item for item in bgp.evidence)
    assert not any("192.0.2.1" in item for item in bgp.evidence)


def test_ospf_interface_authentication_is_recognized():
    sample = """
hostname EDGE1
router ospf 10
 network 10.0.0.0 0.0.0.255 area 0
!
interface GigabitEthernet0/0
 ip ospf authentication message-digest
 ip ospf message-digest-key 1 md5 REDACTED
!
"""
    findings = audit_config(parse_config(sample, "edge.cfg"))
    assert not any(f.rule_id == "CISCO-019" for f in findings)
