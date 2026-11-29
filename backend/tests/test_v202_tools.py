"""v2.0.2: sanitiser, Nipper comparison and configuration documentation."""
import json
import re
from pathlib import Path

from app.nipper_compare import compare, parse_nipper, run_netaudit
from app.parser import parse_config
from app.rules import audit_config
from app.sanitize import Sanitizer, verify
from app.config_doc import document

FIXTURE = Path(__file__).parent / "fixtures" / "lab_edge_iosxe176.txt"
FORTI = Path(__file__).resolve().parents[2] / "samples" / "fortigate-sample.conf"


def test_sanitised_config_gives_identical_findings_and_hides_identity():
    text = FIXTURE.read_text()
    s = Sanitizer(b"k" * 32)
    clean = s.sanitize(text)
    assert verify(text, clean, "r.txt") == []
    assert len(clean.splitlines()) == len(text.splitlines())
    host = re.search(r"(?m)^hostname (\S+)", text).group(1)
    community = re.search(r"snmp-server community (\S+)", text).group(1)
    assert host not in clean and community not in clean and "Lab#k3y7" not in clean
    original_ips = {ip for ip in re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.\w])", text)
                    if not ip.startswith(("0.", "255.", "224.")) and int(ip.split(".")[0]) < 224}
    assert not [ip for ip in original_ips if re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", clean)]
    assert Sanitizer(b"k" * 32).sanitize(text) == clean               # deterministic for one key
    assert Sanitizer(b"j" * 32).sanitize(text) != clean               # different key, different pseudonyms
    assert verify(FORTI.read_text(), s.sanitize(FORTI.read_text()), "f.conf") == []


def test_prefix_preserving_ip_mapping_keeps_subnets_and_privacy():
    import ipaddress
    s = Sanitizer(b"p" * 32)
    a, b, other = s.ip("10.20.30.40"), s.ip("10.20.30.41"), s.ip("10.21.0.1")
    assert ipaddress.ip_network(a + "/24", strict=False) == ipaddress.ip_network(b + "/24", strict=False)
    assert a.split(".")[0] == "10" and s.ip("192.168.5.5").startswith("192.168.") and ipaddress.ip_address(s.ip("172.20.1.1")).is_private
    assert s.ip("255.255.255.0") == "255.255.255.0" and s.ip("0.0.0.255") == "0.0.0.255" and a != "10.20.30.40"
    assert ipaddress.ip_network(a + "/16", strict=False) != ipaddress.ip_network(other + "/16", strict=False)


NIPPER = """<h2 id="SECURITY.INTRO">Introduction</h2>
<h2 id="SECURITY.TNA-PRO-0015" class="sect-high">STP BPDU Guard Was Not Enabled</h2><div>x</div>
<h2 id="SECURITY.SNMP-CLEARTEXT-ENABLED" class="sect-low">Clear-Text SNMP In Use</h2><ul><li>TID: TNA-SNMP-0001.</li></ul>
<h2 id="SECURITY.SOMETHING-NEW" class="sect-med">Something New</h2><ul><li>TID: TNA-NEW-0001.</li></ul>
<h2 id="SECURITY.CONCLUSIONS">Conclusions</h2>
<h1 id="NISTNVD">NVD</h1><p>CVE-2099-0001 CVE-2099-0002</p>
<h1 id="PSIRTAUDIT">PSIRT</h1><p>cisco-sa-demo-one CVE-2099-0003</p>
<h1 id="STIG">STIG</h1><table><tr> <td>SRG-APP-000142-NDM-000245</td> <td>CCI-000382</td> <td>CAT-I</td> <td><img class="failActionIcon" src="s" alt="" /></td> <td>R1</td> <td><a href="#STIG.0.V-200001">V-200001</a></td> </tr></table>
<h1 id="CONFIG">Config</h1>"""


def test_nipper_report_parsing_and_comparison():
    nip = parse_nipper(NIPPER)
    assert [x["id"] for x in nip["security"]] == ["TNA-PRO-0015", "TNA-SNMP-0001", "TNA-NEW-0001"]
    assert nip["nvd_cves"] == ["CVE-2099-0001", "CVE-2099-0002"] and nip["psirt_advisories"] == ["cisco-sa-demo-one"]
    assert nip["stig"][0] == {"vid": "V-200001", "srg": "SRG-APP-000142-NDM-000245", "cci": "CCI-000382", "category": "CAT-I", "status": "Open"}
    na = run_netaudit(FIXTURE.read_text(), "r.txt", None, None)
    res = compare(nip, na)
    out = {r["id"]: r["outcome"] for r in res["security"]}
    assert out == {"TNA-PRO-0015": "Nipper only", "TNA-SNMP-0001": "Matched", "TNA-NEW-0001": "No mapping yet"}
    assert res["nvd"]["nipper_only"] == ["CVE-2099-0001", "CVE-2099-0002"] and "CISCO-021" in res["netaudit_only"]


def test_configuration_documentation_has_no_secrets():
    text = FIXTURE.read_text()
    doc = document(parse_config(text, "r.txt"))
    assert len(doc["interfaces"]) >= 5 and doc["acls"] and doc["users"] and doc["lines"]
    blob = json.dumps(doc)
    assert "Lab#k3y7" not in blob and re.search(r"snmp-server community (\S+)", text).group(1) not in blob
    assert all(u["credential"] for u in doc["users"])
    assert document(parse_config(FORTI.read_text(), "f.conf"))["interfaces"]


# ------------------------------------------------------------------ v2.0.3: offline NVD feed, IOS XE ranges, vendor data
def test_ios_xe_versions_order_and_ranges_match_exact_builds():
    from app import intel
    k = lambda v: intel.version_key("ios-xe", v)
    assert k("17.6") < k("17.6.5") < k("17.6.6") < k("17.6.6a") < k("17.6.7") < k("17.9.1") and k("17.06.06a") == k("17.6.6a")
    assert not intel.in_range("17.6.6a", {"start": "17.6", "start_inclusive": True, "end": "17.6.6a", "end_inclusive": False}, "ios-xe")
    assert intel.in_range("17.6.6", {"start": "17.6", "start_inclusive": True, "end": "17.6.6a", "end_inclusive": False}, "ios-xe")
    assert not intel.in_range("17.6.6a", {"end": "17.3.3", "end_inclusive": False}, "ios-xe")
    rec = intel.validate_record({"id": "CVE-2099-1", "affected": [{"os_family": "ios-xe", "versions": [],
                                 "ranges": [{"start": "17.6", "start_inclusive": True, "end": "17.6.7", "end_inclusive": False}]}]})
    hit, _ = intel.match_device("Cisco IOS", {"os_name": "Cisco IOS XE", "os_build": "17.06.06a"}, "", [rec], {})
    assert hit[0]["vuln_id"] == "CVE-2099-1" and "range" in hit[0]["reason"]


def _feed_cve(**extra):
    return {"id": "CVE-2099-0100", "published": "2099-01-01T00:00:00", "vulnStatus": "Awaiting Analysis",
            "descriptions": [{"lang": "en", "value": "A vulnerability in the SNMP subsystem of Cisco IOS XE Software could allow a DoS."}],
            "references": [{"url": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-snmp-demo-AbC123"}],
            "affected": [{"source": "psirt@cisco.com", "affectedData": [
                {"vendor": "Cisco", "product": "Cisco IOS XE Software", "versions": [{"version": "17.6.6a", "status": "affected"},
                                                                                    {"version": "n/a", "status": "affected"}]},
                {"vendor": "Cisco", "product": "Cisco IOS XE Catalyst SD-WAN", "versions": [{"version": "16.9.1", "status": "affected"}]}]}],
            **extra}


def test_record_from_vendor_data_with_advisory_and_inferred_prerequisite():
    from app import intel_builder
    rec = intel_builder.record_from_cve(_feed_cve(), {"ios-xe", "ios", "fortios"})
    assert rec["affected"] == [{"os_family": "ios-xe", "versions": ["17.6.6a"], "ranges": []}]
    assert rec["advisory_ids"] == ["cisco-sa-snmp-demo-AbC123"] and rec["prerequisites"] == ["cisco.snmp_enabled"]
    forti = {"id": "CVE-2099-0200", "descriptions": [{"lang": "en", "value": "A heap overflow in the SSL-VPN of FortiOS allows RCE."}],
             "affected": [{"affectedData": [{"vendor": "Fortinet", "product": "FortiOS", "versions": [
                 {"version": "7.4.0", "lessThanOrEqual": "7.4.2", "status": "affected", "versionType": "semver"}]}]}],
             "references": [{"url": "https://fortiguard.fortinet.com/psirt/FG-IR-99-001"}]}
    fr = intel_builder.record_from_cve(forti, {"fortios"})
    assert fr["affected"][0]["ranges"] == [{"start": "7.4.0", "start_inclusive": True, "end": "7.4.2", "end_inclusive": True}]
    assert fr["advisory_ids"] == ["FG-IR-99-001"] and fr["prerequisites"] == []      # phrase is not "A vulnerability in the ..."
    assert intel_builder.infer_prerequisites("A vulnerability in the web UI feature of Cisco IOS XE Software", {"ios-xe"}) == ["cisco.web_ui_enabled"]
    assert intel_builder.infer_prerequisites("A vulnerability in the TACACS+ protocol of Cisco IOS XE Software", {"ios-xe"}) == []


def test_offline_feed_build_merges_and_flags_kev(tmp_path):
    import lzma
    from app import intel, intel_builder
    other = {"id": "CVE-2099-0300", "descriptions": [{"lang": "en", "value": "Unrelated product"}],
             "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:thing:1.0:*:*:*:*:*:*:*"}]}]}]}
    both = _feed_cve(id="CVE-2099-0101", configurations=[{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:cisco:ios:15.2\\(7\\)e4:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", "versionStartIncluding": "17.6", "versionEndExcluding": "17.6.7"}]}]}])
    feed = tmp_path / "CVE-all.json.xz"
    with lzma.open(feed, "wt", encoding="utf-8") as fh:
        json.dump({"timestamp": "2099", "cve_count": 3, "cve_items": [_feed_cve(), other, both]}, fh, indent=2)
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"catalogVersion": "2099.01.01", "vulnerabilities": [{"cveID": "CVE-2099-0101", "dateAdded": "2099-01-02"}]}))
    keys = tmp_path / "keys"
    assert intel_builder.main(["keygen", "--out", str(keys)]) == 0
    out = tmp_path / "b.zip"
    assert intel_builder.main(["build", "--key", str(keys / "netaudit-intel-private.pem"), "--out", str(out),
                               "--nvd-feed", str(feed), "--kev-file", str(kev)]) == 0
    pub = (keys / "netaudit-intel-public.txt").read_text().strip()
    verified = intel.verify_bundle(out.read_bytes(), {intel.parse_public_key(pub)[1]: pub})
    recs = {r["id"]: r for r in verified.records}
    assert set(recs) == {"CVE-2099-0100", "CVE-2099-0101"} and recs["CVE-2099-0101"]["kev"] is True
    fams = {a["os_family"]: a for a in recs["CVE-2099-0101"]["affected"]}
    assert fams["ios"]["versions"] == ["15.2(7)e4"] and fams["ios-xe"]["ranges"] and fams["ios-xe"]["versions"] == ["17.6.6a"]
    merged = intel_builder.merge_records([{"id": "X", "affected": [{"os_family": "ios-xe", "versions": ["1"], "ranges": []}], "cves": ["X"]},
                                          {"id": "X", "affected": [{"os_family": "ios-xe", "versions": ["2"], "ranges": []}], "cves": ["X"]}])
    assert len(merged) == 1 and merged[0]["affected"][0]["versions"] == ["1", "2"]


# ------------------------------------------------------------------ v2.0.3: SCAP data streams and built-in STIG checks
DATASTREAM = b"""<?xml version="1.0" encoding="UTF-8"?>
<ds:data-stream-collection xmlns:ds="http://scap.nist.gov/schema/scap/source/1.2" id="scap_test_collection">
 <ds:component id="scap_test_comp_xccdf">
  <xccdf:Benchmark xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2" id="xccdf_mil.disa.stig_benchmark_Cisco_IOS-XE_Router_NDM_STIG">
   <xccdf:title>Cisco IOS XE Router NDM STIG SCAP Benchmark - synthetic</xccdf:title>
   <xccdf:plain-text id="xccdf_mil.disa.stig_plain-text_release-info">Release: 7 Benchmark Date: 01 Apr 2099</xccdf:plain-text>
   <xccdf:version>003.005</xccdf:version>
   <xccdf:Group id="xccdf_mil.disa.stig.cisco_group_V-215832"><xccdf:title>SRG-APP-000171-NDM-000258</xccdf:title>
    <xccdf:Rule id="xccdf_mil.disa.stig.cisco_rule_SV-215832r960960_rule" severity="high"><xccdf:version>CISC-ND-000620</xccdf:version>
     <xccdf:title>The Cisco router must only store cryptographic representations of passwords.</xccdf:title>
     <xccdf:description>&lt;VulnDiscussion&gt;Passwords.&lt;/VulnDiscussion&gt;</xccdf:description>
     <xccdf:ident system="http://cyber.mil/cci">CCI-000196</xccdf:ident><xccdf:fixtext>service password-encryption</xccdf:fixtext>
     <xccdf:check system="http://oval.mitre.org/XMLSchema/oval-definitions-5"><xccdf:check-content-ref href="#oval"/></xccdf:check>
     <xccdf:check system="http://scap.nist.gov/schema/ocil/2"><xccdf:check-content>Verify service password-encryption.</xccdf:check-content></xccdf:check>
    </xccdf:Rule></xccdf:Group>
   <xccdf:Group id="xccdf_mil.disa.stig.cisco_group_V-216646"><xccdf:title>SRG-NET-000019-RTR-000007</xccdf:title>
    <xccdf:Rule id="xccdf_mil.disa.stig.cisco_rule_SV-216646r945857_rule" severity="low"><xccdf:version>CISC-RT-000060</xccdf:version>
     <xccdf:title>Inactive interfaces disabled.</xccdf:title><xccdf:description>x</xccdf:description></xccdf:Rule></xccdf:Group>
   <xccdf:Group id="xccdf_mil.disa.stig.cisco_group_V-215855"><xccdf:title>SRG</xccdf:title>
    <xccdf:Rule id="xccdf_mil.disa.stig.cisco_rule_SV-215855r1_rule" severity="medium"><xccdf:version>CISC-ND-009999</xccdf:version>
     <xccdf:title>A rule with no built-in check.</xccdf:title><xccdf:description>x</xccdf:description></xccdf:Rule></xccdf:Group>
  </xccdf:Benchmark>
 </ds:component>
</ds:data-stream-collection>"""

STIG_CFG = """hostname R1
service timestamps log datetime msec localtime
service password-encryption
ip bootp server
login block-for 900 attempts 3 within 120
login on-failure log
login on-success log
aaa new-model
aaa common-criteria policy PW
 min-length 15
 upper-case 1
aaa authentication login VTY group tacacs+ local
aaa authentication login CON local
username admin privilege 15 secret 9 $9$abc
username second privilege 1 secret 9 $9$def
archive
 log config
  logging enable
logging userinfo
logging buffered 64000 informational
logging host 192.0.2.10
logging host 192.0.2.11
ntp authentication-key 1 hmac-sha2-256 7 0822455D0A16
ntp authenticate
ntp trusted-key 1
ntp server 192.0.2.20 key 1
ntp server 192.0.2.21 key 1
snmp-server group V3 v3 priv
tacacs server A
 address ipv4 192.0.2.30
tacacs server B
 address ipv4 192.0.2.31
ip ssh server algorithm mac hmac-sha2-256 hmac-sha1
ip ssh server algorithm encryption aes256-ctr aes128-gcm
ip access-list standard MGMT
 10 permit 192.0.2.0 0.0.0.255
 20 deny any log
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0
 no ip redirects
 no ip unreachables
 no ip proxy-arp
router bgp 65000
 neighbor 192.0.2.50 remote-as 65000
 neighbor 192.0.2.50 update-source Loopback0
 neighbor 192.0.2.60 remote-as 65100
 neighbor 192.0.2.60 ttl-security hops 1
 neighbor 192.0.2.60 maximum-prefix 100
line con 0
 exec-timeout 5 0
 login authentication CON
line vty 0 1
 access-class MGMT in
 exec-timeout 4 30
 login authentication VTY
 transport input ssh
line vty 2 15
 transport input none
"""


def test_builtin_stig_checks_follow_disa_check_text():
    from app import stig_checks
    from app.parser import CISCO_IOS
    r = {k: v["result"] for k, v in stig_checks.run_all(STIG_CFG, CISCO_IOS).items()}
    expect = {"CISC-ND-000010": "PASS", "CISC-ND-000090": "PASS", "CISC-ND-000140": "MANUAL_REVIEW", "CISC-ND-000150": "PASS",
              "CISC-ND-000160": "FAIL", "CISC-ND-000210": "PASS", "CISC-ND-000280": "PASS", "CISC-ND-000380": "NOT_APPLICABLE",
              "CISC-ND-000470": "FAIL", "CISC-ND-000490": "FAIL", "CISC-ND-000550": "PASS", "CISC-ND-000570": "PASS",
              "CISC-ND-000580": "FAIL", "CISC-ND-000620": "PASS", "CISC-ND-000720": "PASS", "CISC-ND-000980": "PASS",
              "CISC-ND-001030": "PASS", "CISC-ND-001140": "MANUAL_REVIEW", "CISC-ND-001150": "PASS", "CISC-ND-001200": "FAIL",
              "CISC-ND-001210": "PASS", "CISC-ND-001260": "PASS", "CISC-ND-001370": "FAIL", "CISC-ND-001410": "FAIL",
              "CISC-ND-001450": "PASS", "CISC-ND-001470": "MANUAL_REVIEW", "CISC-RT-000190": "PASS", "CISC-RT-000470": "PASS",
              "CISC-RT-000560": "FAIL", "CISC-RT-000580": "PASS"}
    assert {k: r[k] for k in expect} == expect
    wide = STIG_CFG.replace("10 permit 192.0.2.0 0.0.0.255", "10 permit 10.0.0.0 0.0.255.255")
    assert stig_checks.run_all(wide, CISCO_IOS)["CISC-ND-000140"]["result"] == "FAIL"
    assert stig_checks.run_all(STIG_CFG, "Fortinet FortiGate") == {}


def test_scap_datastream_import_uses_builtin_checks_and_default_bindings():
    from fastapi.testclient import TestClient
    from app import stig
    from app.main import app
    bench, controls = stig.parse_xccdf(DATASTREAM)
    assert bench["platform"] == "Cisco IOS" and "Release: 7" in bench["release_info"]
    assert [c["group_id"] for c in controls] == ["V-215832", "V-216646", "V-215855"]
    assert controls[0]["control_id"] == "SV-215832r960960_rule" and controls[0]["check_text"] == "Verify service password-encryption."
    client = TestClient(app)
    imp = client.post("/api/stig", files={"file": ("ds.xml", DATASTREAM)}).json()
    assert imp["controls"] == 3 and imp["built_in_checks"] == 1
    bid = imp["benchmark_id"]
    ctrl = {c["stig_id"]: c for c in client.get(f"/api/stig/{bid}/controls").json()["controls"]}
    assert ctrl["CISC-RT-000060"]["bindings"] == ["CISCO-080"]
    audit = client.post("/api/audits", files=[("files", ("r1.txt", STIG_CFG.encode()))]).json()
    device = client.get(f"/api/audits/{audit['audit_id']}/stig/{bid}").json()["devices"][0]
    results = {r["stig_id"]: r for r in device["results"]}
    assert results["CISC-ND-000620"]["status"] == "Not a Finding" and results["CISC-ND-000620"]["basis"] == "automated"
    assert results["CISC-ND-009999"]["status"] == "Not Reviewed"
    client.delete(f"/api/stig/{bid}")
