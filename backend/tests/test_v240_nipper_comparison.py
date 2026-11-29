"""v2.4.0: checks added or corrected after comparing NetAudit with Nipper on the same configurations.

All inputs are synthetic. See docs/NIPPER-COMPARISON.md for the comparison itself.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app import intel
from app.assessment import rule_outcomes, run_rules
from app.cisco_hardening import _XLAT, decode_type7, default_passwords
from app.cis import evaluate_device
from app.intel_builder import _cpe_unescape
from app.parser import parse_config
from app.rules import audit_config

VENDORS = Path(__file__).parent / "fixtures" / "vendors"


def _audit(text: str, name: str = "t.cfg"):
    return audit_config(parse_config(text, name))


def _ids(text: str, name: str = "t.cfg") -> set[str]:
    return {f.rule_id for f in _audit(text, name)}


def _type7(plain: str, seed: int = 2) -> str:
    """Encoder used only to build test input."""
    return f"{seed:02d}" + "".join(f"{ord(ch) ^ ord(_XLAT[(seed + i) % len(_XLAT)]):02X}" for i, ch in enumerate(plain))


IOS = """!
version 15.2
hostname lab-rtr
service password-encryption
enable secret 9 $9$abcdefghijklmn$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ
username ops privilege 15 secret 9 $9$abcdefghijklmn$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
!
line vty 0 4
 transport input ssh
!
end
"""


# ----------------------------------------------------------------------------- Cisco IOS hardening
def test_type7_decoder_round_trips():
    for word in ("cisco", "Str0ng-Not-Default", "x"):
        assert decode_type7(_type7(word, 7)) == word
    assert decode_type7("zz") is None


def test_config_change_logging_and_keepalives():
    ids = _ids(IOS)
    assert {"CISCO-085", "CISCO-086"} <= ids
    fixed = IOS.replace("!\nline vty", "archive\n log config\n  logging enable\nservice tcp-keepalives-in\nservice tcp-keepalives-out\n!\nline vty")
    assert not {"CISCO-085", "CISCO-086"} & _ids(fixed)
    half = IOS.replace("!\nline vty", "service tcp-keepalives-in\n!\nline vty")
    f = [x for x in _audit(half) if x.rule_id == "CISCO-086"]
    assert f and "out" in " ".join(e.text if hasattr(e, "text") else str(e) for e in f[0].evidence).lower()


@pytest.mark.parametrize("line", [
    "username backup password 7 {t7}",
    "enable password cisco",
    "line con 0\n password 7 {t7}",
])
def test_default_password_is_critical_and_never_shown(line):
    text = IOS.replace("!\nline vty", line.format(t7=_type7("cisco")) + "\n!\nline vty")
    f = [x for x in _audit(text) if x.rule_id == "CISCO-087"]
    assert f and f[0].severity == "Critical"
    dump = repr(f[0].__dict__) + repr(default_passwords(parse_config(text, "t.cfg")))
    assert "cisco" not in dump.lower().replace("cisco ios", "").replace("cisco-087", "")
    assert _type7("cisco") not in dump


def test_strong_or_hashed_passwords_are_not_defaults():
    text = IOS.replace("!\nline vty", f"username backup password 7 {_type7('Gq7#vR2!mLx9')}\n!\nline vty")
    assert "CISCO-087" not in _ids(text)
    assert "CISCO-087" not in _ids(IOS)            # only type 9 secrets


# ----------------------------------------------------------------------------- flat IOS (no indentation)
def test_flat_ios_is_reindented_without_moving_line_numbers():
    flat = "\n".join(l.strip() for l in IOS.splitlines()) + "\n"
    flat = flat.replace("interface GigabitEthernet0/0\n", "interface GigabitEthernet0/0\nno ip proxy-arp\n")
    for n in range(1, 4):
        flat = flat.replace("!\nline vty", f"interface Loopback{n}\nip address 10.0.{n}.1 255.255.255.255\nshutdown\n!\nline vty")
    cfg = parse_config(flat, "flat.cfg")
    assert cfg.metadata.get("reindented") is True
    src = flat.splitlines()
    assert [l.strip() for l in cfg.lines[:len(src)]] == [l.strip() for l in src]      # same lines, same numbers
    assert cfg.lines[src.index("no ip proxy-arp")].startswith(" ")
    ids = {f.rule_id for f in audit_config(cfg)}
    assert "CISCO-042" not in ids or all("GigabitEthernet0/0" not in str(f.evidence) for f in audit_config(cfg) if f.rule_id == "CISCO-042")


def test_indented_ios_is_left_alone():
    assert not parse_config(IOS, "t.cfg").metadata.get("reindented")


# ----------------------------------------------------------------------------- NX-OS
NXOS = """!Command: show running-config
version 9.3(8) Bios:version 05.45
hostname nx-test
feature ssh
username admin password 5 $5$ABCDEF$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO  role network-admin
username legacy password 5 $1$ABCDEF$abcdefghijklmnopqrst  role network-operator
username nopass password 5 !  role network-operator
interface port-channel10
  switchport mode trunk
  vpc peer-link
interface Ethernet1/1
  switchport mode trunk
interface Ethernet1/2
  switchport mode trunk
  switchport trunk allowed vlan 10,20
interface Ethernet1/3
  switchport access vlan 10
interface Ethernet1/4
  switchport mode trunk
  channel-group 10 mode active
"""


def _nx(rule_id: str, text: str = NXOS):
    return [f for f in _audit(text, "nx.cfg") if f.rule_id == rule_id]


def test_nxos_user_without_password_or_key():
    f = _nx("NXOS-020")
    assert f and "nopass" in str(f[0].evidence) and "admin" not in str(f[0].evidence).replace("network-admin", "")
    assert not _nx("NXOS-020", NXOS.replace("username nopass password 5 !  role network-operator\n",
                                            "username nopass password 5 !  role network-operator\nusername nopass sshkey ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n"))


def test_nxos_md5_crypt_but_not_sha256_crypt():
    f = _nx("NXOS-021")
    assert f and "legacy" in str(f[0].evidence) and "admin " not in str(f[0].evidence)
    assert not _nx("NXOS-021", NXOS.replace("$1$", "$5$"))


def test_nxos_cdp_and_source_route_defaults():
    assert _nx("NXOS-022") and _nx("NXOS-025")
    fixed = NXOS + "no cdp enable\nno ip source-route\n"
    assert not _nx("NXOS-022", fixed) and not _nx("NXOS-025", fixed)


def test_nxos_trunk_without_vlan_list_skips_peer_link_and_members():
    ev = str(_nx("NXOS-023")[0].evidence)
    assert "Ethernet1/1" in ev and "Ethernet1/2" not in ev and "port-channel10" not in ev and "Ethernet1/4" not in ev


def test_nxos_bpdu_guard_on_access_ports():
    assert "Ethernet1/3" in str(_nx("NXOS-024")[0].evidence)
    assert not _nx("NXOS-024", NXOS + "spanning-tree port type edge bpduguard default\n")


# ----------------------------------------------------------------------------- ASA
ASA = """: Saved
ASA Version 9.16(4)
hostname fw-test
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.252
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
object network WEB
 host 10.2.2.2
access-list OUTSIDE_IN extended permit tcp any object WEB eq https
access-list OUTSIDE_IN extended permit tcp host 203.0.113.9 any eq https
access-list OUTSIDE_IN extended deny ip any any log
access-list SPLIT standard permit 10.0.0.0 255.0.0.0
access-group OUTSIDE_IN in interface outside
"""


def _asa(rule_id: str, text: str = ASA):
    return [f for f in _audit(text, "asa.cfg") if f.rule_id == rule_id]


def test_asa_console_proxy_arp_and_scanning():
    assert _asa("ASA-028") and _asa("ASA-030")
    assert "outside" in str(_asa("ASA-029")[0].evidence) and "inside" not in str(_asa("ASA-029")[0].evidence)
    fixed = ASA + "console timeout 10\nsysopt noproxyarp outside\nthreat-detection scanning-threat shun\n"
    assert not (_asa("ASA-028", fixed) or _asa("ASA-029", fixed) or _asa("ASA-030", fixed))


def test_asa_any_destination_ignores_split_tunnel_list():
    ev = str(_asa("ASA-031")[0].evidence)
    assert "203.0.113.9" in ev and "SPLIT" not in ev and "object WEB" not in ev and len(_asa("ASA-031")[0].evidence) == 1


def test_asa_ssh_version_one_and_two_is_flagged():
    assert _asa("ASA-004", ASA + "ssh version 1 2\n") and not _asa("ASA-004", ASA + "ssh version 2\n")


def test_asa_cis_ssh_v2_follows_release():
    def status(text):
        cfg = parse_config(text, "asa.cfg")
        run = run_rules(cfg)
        res = evaluate_device(cfg, rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True))
        return next(r for r in res["results"] if r["id"] == "1.6.2")["status"]
    assert status(ASA) == "PASS"                                    # 9.16 accepts only SSH v2
    assert status(ASA.replace("9.16(4)", "9.8(4)")) == "FAIL"
    assert status(ASA + "ssh version 1 2\n") == "FAIL"


# ----------------------------------------------------------------------------- FortiGate
def test_fortigate_admin_hardening():
    hardened = (VENDORS / "fortigate-hardened.conf").read_text()
    assert not {"FGT-017", "FGT-018", "FGT-019"} & _ids(hardened, "fgt.conf")
    weak = hardened.replace("    set pre-login-banner enable\n", "").replace("    set admin-lockout-duration 900\n", "")
    weak = weak.replace("config system password-policy\n    set status enable", "config system password-policy\n    set status disable")
    assert {"FGT-017", "FGT-018", "FGT-019"} <= _ids(weak, "fgt.conf")


# ----------------------------------------------------------------------------- vulnerability matching
def test_nxos_dotted_image_versions_normalise():
    assert intel.normalise("nx-os", "9.2.3") == "9.2(3)"
    assert intel.normalise("nx-os", "9.3(8)") == "9.3(8)"
    k = lambda v: intel.version_key("nx-os", v)
    assert k("9.3(8)") < k("9.3(10)") < k("10.1(1)")
    assert k("7.0(3)I7(9)") < k("7.0(3)I7(10)")


def test_asa_version_keys_order_interim_builds():
    k = lambda v: intel.version_key("asa", intel.normalise("asa", v) or v)
    assert k("9.8(4)") < k("9.8(4)10") < k("9.8(4)45") < k("9.12(1)") < k("9.16(4)")


def test_cpe_range_bounds_are_unescaped():
    assert _cpe_unescape(r"9.8\(4\)") == "9.8(4)"
    assert _cpe_unescape("17.3.1") == "17.3.1"


# ----------------------------------------------------------------------------- builder -> signed bundle -> import -> match
def _nvd_cve(cid, matches):
    return {"id": cid, "published": "2024-01-01T00:00:00", "descriptions": [{"lang": "en", "value": f"Synthetic {cid}."}],
            "configurations": [{"nodes": [{"cpeMatch": matches}]}], "metrics": {}}


def test_builder_output_survives_signed_import_and_matches():
    import json
    from app.intel_builder import record_from_cve
    fams = {"ios", "ios-xe", "asa", "nx-os", "fortios"}
    cves = [
        _nvd_cve("CVE-2099-0001", [{"vulnerable": True, "criteria": "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": "9.2\\(1\\)", "versionEndExcluding": "9.2\\(4\\)"}]),
        _nvd_cve("CVE-2099-0002", [{"vulnerable": True, "criteria": "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": "9.16.0", "versionEndExcluding": "9.16.4.19"}]),
        _nvd_cve("CVE-2099-0003", [{"vulnerable": True, "criteria": "cpe:2.3:o:cisco:nexus_7000_firmware:8.0\\(1\\):*:*:*:*:*:*:*"},
                                   {"vulnerable": True, "criteria": "cpe:2.3:h:cisco:nexus_7000:-:*:*:*:*:*:*:*"}]),
        _nvd_cve("CVE-2099-0004", [{"vulnerable": True, "criteria": "cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*", "versionEndExcluding": "15.9"},
                                   {"vulnerable": True, "criteria": "cpe:2.3:o:cisco:ios:15.2\\(4\\)m:*:*:*:*:*:*:*"}]),
    ]
    recs = [record_from_cve(c, fams) for c in cves]
    assert recs[2]["affected"] == [{"os_family": "nx-os", "versions": ["8.0(1)"], "ranges": []}]
    assert recs[3]["affected"][0]["ranges"] == []                       # classic IOS: ranges dropped at build time
    pem, pub, kid = intel.generate_keypair()
    blob = intel.sign_bundle(pem, {"bundle_version": "t240"}, {"data/vulnerabilities.jsonl":
                                                              "\n".join(json.dumps(r) for r in recs).encode()})
    loaded = intel.verify_bundle(blob, {kid: pub}).records          # ASA / NX-OS ranges are accepted
    assert len(loaded) == 4
    nx, _ = intel.match_device("Cisco NX-OS", {"os_version": "9.2(3)"}, "", loaded, {})
    assert [(m["vuln_id"], m["match"], m["status"]) for m in nx] == [("CVE-2099-0001", "range", "potentially_affected")]
    assert "Software Checker" in nx[0]["reason"]
    assert intel.match_device("Cisco NX-OS", {"os_version": "9.2(4)"}, "", loaded, {})[0] == []
    asa_in, _ = intel.match_device("Cisco ASA", {"os_version": "9.16(4)"}, "", loaded, {})
    asa_out, _ = intel.match_device("Cisco ASA", {"os_version": "9.16(4)19"}, "", loaded, {})
    assert [m["vuln_id"] for m in asa_in] == ["CVE-2099-0002"] and asa_out == []
    with pytest.raises(intel.BundleError, match="exact versions only"):
        intel.validate_record({**recs[3], "affected": [{"os_family": "ios", "versions": [], "ranges": [{"end": "15.9"}]}]})


def test_range_hits_on_exact_families_are_never_affected():
    rec = intel.validate_record({"id": "CVE-2099-0005", "source": "test", "title": "t", "summary": "t", "kev": False,
                                 "affected": [{"os_family": "nx-os", "versions": [], "ranges": [{"start": "9.2(1)", "start_inclusive": True,
                                                                                                  "end": "9.2(4)", "end_inclusive": False}]}],
                                 "prerequisites": ["cisco.web_ui_enabled"]})
    m, _ = intel.match_device("Cisco NX-OS", {"os_version": "9.2(3)"}, "feature nxapi\nnxapi http port 80\n", [rec], {})
    assert m and m[0]["status"] in ("potentially_affected", "manual_review", "not_affected") and m[0]["status"] != "affected"
