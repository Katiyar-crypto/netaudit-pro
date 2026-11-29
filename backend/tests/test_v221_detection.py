"""v2.2.1: stricter platform detection, PAN-OS brace format, UTF-16 uploads, finding-text redaction, corpus harness."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import corpus
from app.main import app
from app.packs.base import panos_statements
from app.parser import (ARISTA_EOS, CHECKPOINT_GAIA, CISCO_IOS, CISCO_IOSXR, CISCO_NXOS, CUMULUS, F5_BIGIP, FRR, HUAWEI_VRP, JUNIPER_JUNOS,
                        LINUX_IPTABLES, PALOALTO_PANOS, RECOGNISED_WITHOUT_RULES, UNKNOWN, parse_config)
from app.rules import audit_config

VENDORS = Path(__file__).parent / "fixtures" / "vendors"

SAMPLES = {
    CISCO_IOSXR: "!! IOS XR Configuration 7.3.2\nhostname xr1\ninterface GigabitEthernet0/0/0/0\n ipv4 address 10.0.0.1 255.255.255.0\n!\n"
                 "route-policy PASS\n  pass\nend-policy\n!\nend\n",
    F5_BIGIP: "#TMSH-VERSION: 15.1.8\nsys global-settings {\n    hostname lb1\n}\nltm node /Common/web1 {\n    address 10.0.0.10\n}\n",
    CUMULUS: "auto lo\niface lo inet loopback\nauto swp1\niface swp1\n    address 10.0.0.1/31\n",
    FRR: "frr version 8.4\nfrr defaults traditional\nhostname leaf1\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n",
    HUAWEI_VRP: "#\nsysname CE1\n#\ninterface GigabitEthernet0/0/1\n ip address 10.0.0.1 255.255.255.0\n#\nreturn\n",
    CHECKPOINT_GAIA: "set hostname gw1\nset interface eth0 ipv4-address 10.0.0.1 mask-length 24\nset interface eth0 state on\n",
    LINUX_IPTABLES: "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
}


@pytest.mark.parametrize("vendor,text", sorted(SAMPLES.items()))
def test_other_platforms_are_never_audited_as_ios(vendor, text):
    cfg = parse_config(text, "device.cfg")
    assert cfg.vendor == vendor and vendor in RECOGNISED_WITHOUT_RULES
    findings = audit_config(cfg)
    assert [f.rule_id for f in findings] == ["GEN-002"]


@pytest.mark.parametrize("text", ["hostname x\ninterface swp1\n", "!\nhostname r1\n!\n", "interface eth0\n mtu 9000\n"])
def test_generic_lines_alone_are_not_ios(text):
    assert parse_config(text, "device.cfg").vendor == UNKNOWN


def test_ios_needs_ios_signals_but_not_much():
    assert parse_config("hostname EDGE1\nrouter bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n", "edge.cfg").vendor == CISCO_IOS
    assert parse_config("hostname R1\nno service password-encryption\n", "r.cfg").vendor == CISCO_IOS
    assert parse_config("hostname R1\n", "cisco-core.cfg").vendor == CISCO_IOS          # filename hint for fragments


def test_rancid_header_names_the_platform():
    assert parse_config("!RANCID-CONTENT-TYPE: cisco-xr\nhostname c1\ninterface GigabitEthernet0/0/0/0\n", "c1").vendor == CISCO_IOSXR
    assert parse_config("#RANCID-CONTENT-TYPE: paloalto\ndeviceconfig {\n  system {\n    hostname fw1;\n  }\n}\n", "fw1").vendor == PALOALTO_PANOS


@pytest.mark.parametrize("name,vendor", [("asa-hardened.txt", "Cisco ASA"), ("nxos-hardened.txt", CISCO_NXOS), ("eos-hardened.txt", ARISTA_EOS),
                                         ("junos-hardened.set", JUNIPER_JUNOS), ("junos-insecure.conf", JUNIPER_JUNOS),
                                         ("panos-insecure.xml", PALOALTO_PANOS), ("fortigate-hardened.conf", "Fortinet FortiGate")])
def test_supported_fixtures_still_detected(name, vendor):
    assert parse_config((VENDORS / name).read_text(), name).vendor == vendor


BRACE = """config {
  mgt-config {
    users {
      admin {
        permissions {
          role-based {
            superuser yes;
          }
        }
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname fw1;
          service {
            disable-telnet yes;
          }
        }
      }
      vsys {
        vsys1 {
          rulebase {
            security {
              rules {
                allow-web {
                  from trust;
                  to untrust;
                  application [ web-browsing ssl ];
                  action allow;
                }
              }
            }
          }
        }
      }
    }
  }
}
"""


def test_panos_brace_format_matches_xml_paths():
    st = [s for s, _ in panos_statements(BRACE)]
    assert "set deviceconfig system hostname fw1" in st
    assert "set deviceconfig system service disable-telnet yes" in st
    assert "set mgt-config users admin permissions role-based superuser yes" in st
    assert "set vsys vsys1 rulebase security rules allow-web action allow" in st
    cfg = parse_config(BRACE, "fw1.txt")
    assert cfg.vendor == PALOALTO_PANOS and cfg.hostname == "fw1"
    unwrapped = "deviceconfig {\n  system {\n    hostname fw2;\n  }\n}\n"
    assert [s for s, _ in panos_statements(unwrapped)] == ["set deviceconfig system hostname fw2"]


def test_utf16_upload_is_decoded():
    c = TestClient(app)
    text = (VENDORS / "eos-insecure.txt").read_text()
    for data in (text.encode("utf-16"), text.encode("utf-16-le")):
        r = c.post("/api/audits", files=[("files", ("eos.txt", data))])
        assert r.status_code == 200, r.text
        assert r.json()["files"][0]["vendor"] == ARISTA_EOS


def test_finding_text_is_redacted():
    cfg = parse_config("version 15.2\nhostname R1\nsnmp-server community S3cr3tComm RO 99\nline vty 0 4\n transport input ssh\n", "r.cfg")
    findings = audit_config(cfg)
    assert any(f.rule_id == "CISCO-014" for f in findings)
    assert not any("S3cr3tComm" in f.title + f.description + " ".join(f.evidence) for f in findings)


def test_redaction_precision():
    from app.redaction import redact_line
    assert redact_line("username network passphrase lifetime 12345 warntime 123") == "username network passphrase lifetime 12345 warntime 123"
    assert redact_line("key-string password 0123456789ABCDEF") == "key-string password <REDACTED>"


def test_corpus_harness_clean_on_fixtures(tmp_path):
    out = tmp_path / "run.json"
    assert corpus.main([str(VENDORS), "--out", str(out)]) == 0
    assert out.exists()
