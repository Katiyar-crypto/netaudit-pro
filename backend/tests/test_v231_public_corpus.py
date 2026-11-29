"""v2.3.1: defects found by running NetAudit over public configuration collections (see docs/CORPUS.md).

Every input here is written for the test; none is copied from those projects.
"""
from __future__ import annotations

import random
import time

import pytest

from app.acl_engine import coverage_analysis
from app.assessment import rule_outcomes, run_rules
from app import cis
from app.parser import ARISTA_EOS, CISCO_IOS, CISCO_IOSXR, CISCO_NXOS, JUNIPER_JUNOS, parse_config
from app.redaction import redact_line
from app.rules import audit_config

# --------------------------------------------------------------------------- detection
EOS_NO_BANNER = """!
no aaa root
!
vlan internal order ascending range 1006 1199
!
service routing protocols model multi-agent
!
hostname leaf1
!
vrf instance MGMT
!
management api http-commands
   protocol https
   no shutdown
!
interface Ethernet1
   description uplink
   no switchport
   ip address 10.0.0.1/31
!
interface Management1
   vrf MGMT
   ip address 192.0.2.10/24
!
end
"""

XR_NO_BANNER = """hostname core1
service timestamps log datetime msec
telnet vrf default ipv4 server max-servers 10
domain lookup disable
interface MgmtEth0/RP0/CPU0/0
 ipv4 address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/0/0/0
 ipv4 address 10.0.0.1 255.255.255.252
!
line template vty
 timestamp
!
end
"""


def test_eos_without_banner_is_eos():
    assert parse_config(EOS_NO_BANNER, "leaf1.cfg").vendor == ARISTA_EOS


def test_iosxr_without_banner_is_not_audited_as_ios():
    cfg = parse_config(XR_NO_BANNER, "core1.cfg")
    assert cfg.vendor == CISCO_IOSXR
    assert [f.rule_id for f in audit_config(cfg)] == ["GEN-002"]


@pytest.mark.parametrize("text", [
    "hostname r1\ninterface Ethernet0\n ip address 10.0.0.1/24\n!\ninterface Port-channel1\n no shutdown\n!\nline vty 0 4\n",
    "hostname r1\ninterface Port-channel1.10\n encapsulation dot1Q 10\n ip address 10.1.1.1 255.255.255.0\nrouter rip\n passive-interface default\n",
])
def test_ios_with_cidr_or_port_channel_stays_ios(text):
    assert parse_config(text, "r1.cfg").vendor == CISCO_IOS


def test_nxos_with_cidr_and_port_channel_stays_nxos():
    text = "feature lacp\nfeature interface-vlan\nhostname n1\ninterface port-channel10\n ip address 10.0.0.1/24\ninterface Ethernet1/1\n channel-group 10\n"
    assert parse_config(text, "n1.cfg").vendor == CISCO_NXOS


def test_junos_change_set_without_host_name():
    text = ("delete interfaces ge-0/0/2 disable\nset interfaces ge-0/0/3 unit 0 family inet address 10.3.3.1/24\n"
            "set protocols bgp group EBGP neighbor 203.0.113.6 peer-as 64502\n")
    assert parse_config(text, "change.set").vendor == JUNIPER_JUNOS


# --------------------------------------------------------------------------- PAN-OS names with spaces
PANOS_QUOTED = """set deviceconfig system hostname fw1
set zone "Untrust Zone" network layer3 ethernet1/1
set zone "Untrust Zone" network zone-protection-profile "Edge ZP"
set zone trust network layer3 ethernet1/2
set network profiles zone-protection-profile "Edge ZP" flood tcp-syn enable yes
set rulebase decryption rules "Old rule" type ssl-forward-proxy
set rulebase decryption rules "Old rule" action decrypt
set rulebase decryption rules "Old rule" disabled yes
"""


def _cis(text, name):
    cfg = parse_config(text, name)
    run = run_rules(cfg)
    return {r["id"]: r for r in cis.evaluate_device(cfg, rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True))["results"]}


def test_panos_quoted_zone_names():
    f = [x for x in audit_config(parse_config(PANOS_QUOTED, "fw1.set")) if x.rule_id == "PANOS-017"]
    assert f and f[0].evidence == ["zone trust: no zone protection profile"]


def test_cis_panos_decryption_needs_enabled_decrypt_rule():
    r = _cis(PANOS_QUOTED, "fw1.set")
    assert r["8.1"]["status"] == "FAIL" and "none is an enabled" in r["8.1"]["reason"]
    assert r["6.15"]["status"] == "PASS"
    r = _cis(PANOS_QUOTED.replace('set rulebase decryption rules "Old rule" disabled yes\n', ""), "fw1.set")
    assert r["8.1"]["status"] == "PASS"
    r = _cis(PANOS_QUOTED.replace("action decrypt", "action no-decrypt").replace('set rulebase decryption rules "Old rule" disabled yes\n', ""), "fw1.set")
    assert r["8.1"]["status"] == "FAIL"


# --------------------------------------------------------------------------- EOS NTP
def test_eos_ntp_authenticate_servers_counts():
    text = EOS_NO_BANNER.replace("end\n", "ntp authentication-key 1 sha1 7 0000000A\nntp trusted-key 1\nntp authenticate servers\n"
                                          "ntp server vrf MGMT 192.0.2.50 key 1\nend\n")
    f = [x for x in audit_config(parse_config(text, "leaf1.cfg")) if x.rule_id == "EOS-007"]
    assert not f


# --------------------------------------------------------------------------- redaction of NetAudit's own text
def test_titles_and_explanations_are_not_masked():
    cfg = parse_config("hostname R1\nusername bob privilege 15 nopassword\nline vty 0 4\n transport input ssh\n", "cisco-r1.cfg")
    for f in audit_config(cfg):
        assert "<REDACTED>" not in f.title
    assert redact_line("No enable secret found") == "No enable secret found"
    assert redact_line("No minimum password length is configured") == "No minimum password length is configured"
    assert redact_line("enable password found1x").endswith("<REDACTED>")


def test_quoted_config_in_description_is_still_masked():
    cfg = parse_config("version 15.2\nhostname R1\nsnmp-server community S3cr3tComm RO 99\nline vty 0 4\n transport input ssh\n", "r.cfg")
    assert not any("S3cr3tComm" in f.description for f in audit_config(cfg))


# --------------------------------------------------------------------------- scale
def test_large_ios_acl_coverage_is_fast():
    rng = random.Random(3)
    lines = ["hostname big", "ip access-list extended BIG"]
    for _ in range(3000):
        lines.append(f" {rng.choice(['permit', 'deny'])} tcp 10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.0 0.0.0.255 "
                     f"host 172.16.{rng.randint(0, 255)}.{rng.randint(1, 254)} eq {rng.choice([22, 80, 443])}")
    lines += [" deny ip any any", "interface GigabitEthernet0/0", " ip access-group BIG in", "line vty 0 4"]
    t = time.perf_counter()
    audit_config(parse_config("\n".join(lines), "cisco-big.cfg"))
    assert time.perf_counter() - t < 5


def test_many_subinterfaces_are_fast():
    lines = ["hostname r1", "line vty 0 4"]
    for i in range(3000):
        lines += [f"interface GigabitEthernet0/0.{i}", f" encapsulation dot1Q {i}", f" ip address 10.{i // 250}.{i % 250}.1 255.255.255.0"]
    t = time.perf_counter()
    audit_config(parse_config("\n".join(lines), "cisco-r1.cfg"))
    assert time.perf_counter() - t < 5


def test_hull_prefilter_keeps_results():
    from app.acl_engine import parse_ace
    aces = [a for a in (parse_ace("T", "extended", t, ({}, {})) for t in ["deny ip 10.0.0.0 0.255.255.255 any", "permit tcp 10.1.0.0 0.0.255.255 host 192.0.2.1 eq 443",
                                                 "permit tcp 0.0.0.0 255.255.255.0 any eq 22", "permit tcp host 10.9.9.9 any eq 22",
                                                 "permit tcp 172.16.0.0 0.0.255.255 any eq 22"]) if a]
    pairs = [(l.raw, e.raw) for l, e in coverage_analysis(aces)]
    assert ("permit tcp 10.1.0.0 0.0.255.255 host 192.0.2.1 eq 443", "deny ip 10.0.0.0 0.255.255.255 any") in pairs
    assert any(l == "permit tcp host 10.9.9.9 any eq 22" for l, _ in pairs)


def test_junos_tree_without_system_block():
    text = "interfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                address 10.0.0.1/30;\n            }\n        }\n    }\n}\n" \
           "routing-options {\n    router-id 10.0.0.1;\n    autonomous-system 65000;\n}\n"
    assert parse_config(text, "r1.conf").vendor == JUNIPER_JUNOS


@pytest.mark.parametrize("text,vendor", [
    ("enter candidate\nset / interface ethernet-1/1 admin-state enable\nset / system name host-name leaf1\ncommit now\n", "Nokia SR Linux"),
    ("/configure port 1/1/c1 admin-state enable\n/configure router \"Base\" interface \"system\" ipv4 primary address 10.0.0.1\n", "Nokia SR OS"),
])
def test_nokia_platforms_are_recognised_not_audited(text, vendor):
    cfg = parse_config(text, "n.cfg")
    assert cfg.vendor == vendor and [f.rule_id for f in audit_config(cfg)] == ["GEN-002"]
