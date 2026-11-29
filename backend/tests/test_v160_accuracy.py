"""v1.6.0 detection-accuracy, parser, coverage, redaction and performance regression tests."""
import random
import time

import pytest

from app.coverage import assess_device_coverage
from app.parser import detect_platform, parse_config
from app.redaction import redact_line, redact_lines
from app.rules import _policy_covers, audit_config


def ids(text, name="r.cfg"):
    return [f.rule_id for f in audit_config(parse_config(text, name))]


def coverage(text, name="r.cfg"):
    cfg = parse_config(text, name)
    return {c["control_id"]: c["status"] for c in assess_device_coverage(cfg, audit_config(cfg))}


HARDENED_IOS = """hostname CORE
service password-encryption
no ip source-route
no ip bootp server
no cdp run
ip ssh version 2
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
enable secret 9 $9$abcdefghijk
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no ip proxy-arp
 no ip redirects
line vty 0 4
 access-class 10 in
 transport input ssh
"""


# ------------------------------------------------------------------ IOS default-aware checks
def test_running_config_defaults_are_findings_when_hardening_is_absent():
    found = set(ids("hostname R1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\nline vty 0 4\n transport input ssh\n"))
    assert {"CISCO-022", "CISCO-024", "CISCO-008", "CISCO-025", "CISCO-042", "CISCO-043"} <= found


def test_hardened_configuration_passes_default_aware_checks():
    found = set(ids(HARDENED_IOS))
    assert not found & {"CISCO-004", "CISCO-008", "CISCO-022", "CISCO-024", "CISCO-025", "CISCO-028",
                        "CISCO-042", "CISCO-043", "CISCO-055", "CISCO-056", "CISCO-010"}
    cov = coverage(HARDENED_IOS)
    assert cov["SYS-001"] == cov["SYS-003"] == cov["DISC-001"] == cov["ADMIN-003"] == "Pass"


def test_shutdown_and_loopback_interfaces_are_not_proxy_arp_findings():
    cfg = "hostname R1\nno cdp run\ninterface Loopback0\n ip address 1.1.1.1 255.255.255.255\ninterface Gi0/1\n ip address 10.1.1.1 255.255.255.0\n shutdown\n"
    assert "CISCO-042" not in ids(cfg)


def test_exec_timeout_default_is_not_a_finding_but_zero_and_long_values_are():
    assert "CISCO-028" not in ids("hostname R1\nline vty 0 4\n transport input ssh\n")
    assert "CISCO-028" in ids("hostname R1\nline vty 0 4\n exec-timeout 0 0\n")
    assert "CISCO-028" in ids("hostname R1\nline vty 0 4\n exec-timeout 45\n")
    assert "CISCO-029" in ids("hostname R1\nline con 0\n no exec-timeout\n")
    assert "CISCO-028" not in ids("hostname R1\nline vty 0 4\n exec-timeout 5 0\n")


def test_vty_login_is_evaluated_against_aaa_method_lists():
    base = "hostname R1\naaa new-model\n{lists}line vty 0 4\n transport input ssh\n{login}"
    ok = base.format(lists="aaa authentication login default group tacacs+ local\n", login="")
    assert "CISCO-056" not in ids(ok)
    missing_default = base.format(lists="aaa authentication login VTY group tacacs+ local\n", login="")
    assert "CISCO-056" in ids(missing_default)
    named_ok = base.format(lists="aaa authentication login VTY group tacacs+ local\n", login=" login authentication VTY\n")
    assert "CISCO-056" not in ids(named_ok)
    assert "CISCO-056" in ids("hostname R1\nline vty 0 4\n no login\n transport input ssh\n")


def test_no_service_password_encryption_is_a_finding():
    findings = audit_config(parse_config("hostname R1\nno service password-encryption\n", "r.cfg"))
    hit = next(f for f in findings if f.rule_id == "CISCO-004")
    assert "no service password-encryption" in hit.evidence[0]


def test_every_vty_range_is_checked_for_access_class():
    found = audit_config(parse_config("hostname R1\nline vty 0 4\n transport input ssh\nline vty 5 15\n access-class 10 in\n transport input ssh\n", "r.cfg"))
    hits = [f for f in found if f.rule_id == "CISCO-010"]
    assert len(hits) == 1 and hits[0].section == "line vty 0 4"


def test_snmp_checks():
    found = ids("hostname R1\nsnmp-server group A v3 noauth\nsnmp-server group B v3 auth\nsnmp-server group C v3 auth\n"
                "snmp-server community s3cret view V RO 10\nsnmp-server community open RO\n")
    assert "CISCO-057" in found and "CISCO-035" in found and "CISCO-034" in found
    assert "CISCO-034" not in ids("hostname R1\nsnmp-server community s3cret view V RO 10\n")


def test_banner_text_is_never_parsed_as_configuration():
    cfg = "hostname R1\nbanner motd ^C\nip http server\nline vty 0 4\n transport input telnet\n^C\nline vty 0 4\n transport input ssh\n"
    found = ids(cfg)
    assert "CISCO-002" not in found and "CISCO-001" not in found and "CISCO-005" not in found


def test_flattened_ios_export_without_indentation_still_builds_blocks():
    cfg = "hostname R1\nline vty 0 4\nexec-timeout 0 0\ntransport input ssh\n!\ninterface Gi0/0\nip address 10.0.0.1 255.255.255.0\n"
    found = set(ids(cfg))
    assert "CISCO-028" in found and "CISCO-042" in found


# ------------------------------------------------------------------ platform identification
@pytest.mark.parametrize("text,vendor", [
    (": Saved\nASA Version 9.16(4)\nhostname asa1\ninterface GigabitEthernet0/0\n nameif outside\n security-level 0\n", "Cisco ASA"),
    ("!Command: show running-config\nversion 9.3(8) Bios:version\nfeature ssh\nhostname n9k\ninterface Ethernet1/1\n", "Cisco NX-OS"),
    ("! device: sw1 (DCS-7050SX3, EOS-4.28.3M)\nhostname sw1\ninterface Ethernet1\n", "Arista EOS"),
    ("version 21.4R1;\nsystem {\n    host-name mx1;\n}\n", "Juniper Junos"),
    ("#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0\nconfig system global\n set hostname FW\nend\n", "Fortinet FortiGate"),
    ("hostname R1\nversion 17.9\ninterface Gi1\n", "Cisco IOS"),
])
def test_platform_detection(text, vendor):
    assert detect_platform(text, "device.txt")[0] == vendor


def test_ios_xe_is_identified_and_recognised_platforms_are_not_audited_with_ios_rules():
    assert detect_platform("hostname R1\nversion 17.9\n", "r.cfg") == ("Cisco IOS", "Cisco IOS XE")
    # v2.1: ASA has its own rule pack; it is never assessed with IOS rules.
    asa = audit_config(parse_config("ASA Version 9.16(4)\nhostname asa1\nenable password 8Ry2YjIyt7RRXU24 encrypted\n", "asa.cfg"))
    assert asa and all(f.rule_id.startswith("ASA-") for f in asa) and "ASA-012" not in {f.rule_id for f in asa}
    cfg = parse_config("ASA Version 9.16(4)\nhostname asa1\n", "asa.cfg")
    cov = assess_device_coverage(cfg, audit_config(cfg))
    assert cov and all(c["control_id"].startswith("ASA-") for c in cov)


# ------------------------------------------------------------------ FortiGate
VDOM_CONFIG = """#config-version=FGT100F-7.2.5-FW-build1517-230606:opmode=0:vdom=1
config vdom
edit root
next
edit DMZ
next
end
config global
config system global
    set hostname "FW-HQ"
end
config system interface
    edit "port1"
        set vdom "root"
        set allowaccess ping https ssh
        config ipv6
            set ip6-allowaccess http ping
        end
    next
end
config log fortianalyzer setting
    set status disable
end
end
config vdom
edit root
config firewall address
    edit "WEB"
        set subnet 10.0.0.10 255.255.255.255
    next
end
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "WEB"
        set action accept
        set service "HTTPS"
        set schedule "always"
        set logtraffic all
        set comments "multi-line
comment that mentions config firewall policy and end"
    next
end
next
edit DMZ
config firewall address
    edit "WEB"
        set subnet 10.1.0.10 255.255.255.255
    next
end
config firewall policy
    edit 1
        set srcintf "port3"
        set dstintf "port4"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "ALL"
        set schedule "always"
    next
end
end
"""


def test_fortios_tree_parser_handles_vdoms_nested_tables_and_multiline_values():
    cfg = parse_config(VDOM_CONFIG, "fw.conf")
    assert cfg.hostname == "FW-HQ" and cfg.metadata["multi_vdom"]
    policies = {(p["vdom"], p["policy_id"]): p["settings"].get("action") for p in cfg.metadata["firewall_policies"]}
    assert policies == {("root", "1"): "accept", ("DMZ", "1"): "deny"}
    objects = {(o["vdom"], o["name"]) for o in cfg.metadata["firewall_objects"]}
    assert objects == {("root", "WEB"), ("DMZ", "WEB")}


def test_fortigate_accuracy_fixes():
    found = audit_config(parse_config(VDOM_CONFIG, "fw.conf"))
    rule_ids = [f.rule_id for f in found]
    assert "FGT-003" not in rule_ids            # deny-all is not "overly broad"
    assert "FGT-001" in rule_ids                # ip6-allowaccess http detected
    assert "FGT-004" in rule_ids                # fortianalyzer section present but disabled
    assert "FGT-011" not in rule_ids or all("[DMZ] WEB" in " ".join(f.evidence) for f in found if f.rule_id == "FGT-011")


def test_fortigate_ntp_default_and_explicit_disable():
    base = "config system global\n set hostname FW\nend\n"
    assert "FGT-005" not in ids(base, "fw.conf")
    assert "FGT-005" in ids(base + "config system ntp\n set ntpsync disable\nend\n", "fw.conf")


def test_fortigate_per_policy_hygiene_findings_are_aggregated():
    policies = "".join(f' edit {i}\n  set srcintf "p1"\n  set dstintf "p2"\n  set srcaddr "H{i}"\n  set dstaddr "S"\n'
                       f'  set service "HTTPS"\n  set schedule "always"\n  set action accept\n next\n' for i in range(1, 60))
    found = audit_config(parse_config("config firewall policy\n" + policies + "end\n", "fw.conf"))
    assert [f.rule_id for f in found].count("FGT-006") == 1
    assert [f.rule_id for f in found].count("FGT-007") == 1
    assert "59 enabled accept policies" in next(f for f in found if f.rule_id == "FGT-006").description


def test_fortigate_coverage_uses_fortigate_catalog_only():
    cov = coverage(open(__file__.replace("tests/test_v160_accuracy.py", "../samples/fortigate-sample.conf")).read(), "fw.conf")
    assert not any(k.startswith(("SYS-", "AUTH-", "ADMIN-", "BANNER-")) for k in cov)
    assert cov["FGT-MGMT-001"] in {"Pass", "Fail"}


def _brute_force_shadows(policies):
    found = set()
    for idx, later in enumerate(policies):
        for earlier in policies[:idx]:
            if _policy_covers(earlier, later):
                found.add((later["policy_id"], earlier["policy_id"]))
                break
    return found


def test_indexed_shadow_analysis_matches_brute_force():
    rng = random.Random(1606)
    pool = {"srcintf": ["p1", "p2", "any"], "dstintf": ["p3", "p4"], "srcaddr": ["A", "B", "C", "all"],
            "dstaddr": ["X", "Y", "all"], "service": ["HTTPS", "SSH", "ALL"], "schedule": ["always"]}
    lines = ["config firewall policy"]
    for i in range(1, 400):
        lines.append(f" edit {i}")
        for key, values in pool.items():
            chosen = rng.sample(values, rng.randint(1, min(2, len(values))))
            lines.append(f"  set {key} " + " ".join(f'"{v}"' for v in chosen))
        lines += ["  set action accept", " next"]
    cfg = parse_config("\n".join(lines + ["end"]), "fw.conf")
    expected = _brute_force_shadows(cfg.metadata["firewall_policies"])
    got = set()
    for f in audit_config(cfg):
        if f.rule_id == "FGT-010":
            earlier = f.evidence[0].split(":")[1].split("(")[0].strip()
            later = f.evidence[1].split(":")[1].split("(")[0].strip()
            got.add((later, earlier))
    assert expected and got == expected


def test_large_fortigate_policy_set_is_fast():
    lines = ["config firewall policy"]
    for i in range(1, 4001):
        lines += [f" edit {i}", f'  set srcintf "port{i % 8}"', '  set dstintf "port9"', f'  set srcaddr "h{i}"',
                  f'  set dstaddr "n{i % 50}"', "  set action accept", f'  set service "S{i % 30}"', '  set schedule "always"', " next"]
    start = time.perf_counter()
    audit_config(parse_config("\n".join(lines + ["end"]), "fw.conf"))
    assert time.perf_counter() - start < 5


# ------------------------------------------------------------------ redaction
@pytest.mark.parametrize("line", [
    "username admin secret 9 $9$AbCdEfGh", "tacacs-server key 7 0822455D0A16", " key 7 0822455D0A16",
    " key-string 7 104D000A0618", " ip ospf message-digest-key 1 md5 7 13061E010803",
    "ntp authentication-key 1 md5 104D000A0618 7", "crypto isakmp key MyPSK123 address 0.0.0.0",
    "snmp-server user netops G v3 auth sha AuthPass1 priv aes 128 PrivPass1", " neighbor 10.0.0.2 password 7 0822455D0A16",
    "radius-server key SharedRadius1", " set passwd ENC SH2abcdef", " set psksecret ENC abcdef",
    "snmp-server community Sup3rS3cret RO 10", " ikev1 pre-shared-key AsaPsk123", "snmp-server host 10.1.1.1 version 2c Sup3rS3cret",
])
def test_redaction_patterns(line):
    out = redact_line(line)
    assert "<REDACTED>" in out
    for secret in ("AbCdEfGh", "0822455D0A16", "104D000A0618", "13061E010803", "MyPSK123", "AuthPass1", "PrivPass1",
                   "SharedRadius1", "SH2abcdef", "Sup3rS3cret", "AsaPsk123"):
        assert secret not in out


def test_multiline_private_key_and_fortios_snmp_community_are_redacted():
    lines = ['config system snmp community', ' edit 1', '  set name "CommunityName"', ' next', 'end',
             ' set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----', 'MIIBvTBXBgkqhkiG9w0BBQ0wSjAp', '-----END ENCRYPTED PRIVATE KEY-----"']
    out = "\n".join(redact_lines(lines))
    assert "CommunityName" not in out and "MIIBvTBXBgkq" not in out


def test_finding_evidence_never_contains_credentials():
    cfg = ("hostname R1\nusername bob privilege 15 password 0 PlainTextPw1\nsnmp-server community TopSecretComm RW\n"
           "enable password LegacyEnablePw\n")
    text = " ".join(" ".join(f.evidence) for f in audit_config(parse_config(cfg, "r.cfg")))
    for secret in ("PlainTextPw1", "TopSecretComm", "LegacyEnablePw"):
        assert secret not in text


def test_custom_check_evidence_is_redacted():
    from app.profiles import apply_profile
    profile = {"config": {"all_rules": True, "enabled_rules": [], "severity_overrides": {}, "custom_checks": [
        {"id": "CUSTOM-1", "title": "isakmp", "match_text": "crypto isakmp key", "severity": "High", "category": "c",
         "description": "d", "impact": "i", "recommendation": "r"}]}}
    cfg = parse_config("hostname R1\ncrypto isakmp key SuperSecretPSK address 0.0.0.0\n", "r.cfg")
    hit = next(f for f in apply_profile(profile, cfg, audit_config(cfg)) if f.rule_id == "CUSTOM-1")
    assert "SuperSecretPSK" not in " ".join(hit.evidence)


def test_profiles_never_hide_scope_notices():
    from app.profiles import apply_profile
    profile = {"config": {"all_rules": False, "enabled_rules": ["CISCO-001"], "severity_overrides": {}, "custom_checks": []}}
    cfg = parse_config("hostname x\nsome unknown syntax\n", "unknown.txt")
    cfg.vendor = "Unknown"
    assert [f.rule_id for f in apply_profile(profile, cfg, audit_config(cfg))] == ["GEN-001"]


def test_pdf_renders_findings_with_very_long_evidence_and_text():
    """A reportlab cell cannot span pages; finding cards must split instead of failing the export."""
    from app.models import AuditResult, DeviceSummary, Finding
    from app.reporting import to_pdf
    finding = Finding(rule_id="CISCO-062", title="Long", severity="Medium", category="c", description="d" * 3000,
                      impact="i" * 3000, recommendation="r" * 3000,
                      evidence=[f"seq {i}: permit " + "x" * 300 for i in range(80)])
    audit = AuditResult(audit_id="stress", created_at="2026-11-24T00:00:00+00:00",
                        files=[DeviceSummary(filename="s.cfg", vendor="Cisco IOS", findings=[finding] * 3)],
                        total_findings=3, severity_counts={"Medium": 3})
    assert to_pdf(audit).startswith(b"%PDF")
