"""v2.3.0: firewall rule-base analysis for Cisco ASA, Palo Alto PAN-OS and FortiGate (app/rulebase)."""
from __future__ import annotations

import random
import time
from pathlib import Path

import pytest

from app.parser import parse_config
from app.rulebase import asa, coverage, exposed_services, fortios, panos, redundant, shadowed, summary
from app.rulebase.model import AddrSet, FwRule, RuleBase, SvcSet, Tokens, parse_ip
from app.rules import audit_config

FIX = Path(__file__).parent / "fixtures" / "rulebase"
VENDORS = Path(__file__).parent / "fixtures" / "vendors"


def _findings(name: str):
    text = (FIX / name).read_text()
    return audit_config(parse_config(text, name))


def _ids(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


# --------------------------------------------------------------------------- engine
def _rule(src="any", dst="any", svc=None, action="allow", **kw):
    a = lambda v: AddrSet(any=True) if v == "any" else AddrSet.of([parse_ip(x) for x in v.split(",")])  # noqa: E731
    return FwRule(label=kw.pop("label", "r"), line=None, action=action, src=a(src), dst=a(dst), svc=svc or SvcSet(any=True), **kw)


def test_address_ranges_decide_coverage_not_names():
    wide, narrow = _rule(dst="10.0.0.0/8"), _rule(dst="10.1.1.0/24")
    assert wide.covers(narrow) and not narrow.covers(wide)
    assert AddrSet.of([parse_ip("10.0.0.0/25"), parse_ip("10.0.0.128/25")]).covers(AddrSet.of([parse_ip("10.0.0.0/24")]))


def test_unresolved_names_never_create_coverage():
    known = AddrSet.of([parse_ip("10.0.0.0/8")])
    fqdn = AddrSet.of([], ["fqdn:intranet.example"])
    assert not known.covers(fqdn) and not fqdn.covers(known)
    assert AddrSet(any=True).covers(fqdn) and fqdn.covers(AddrSet.of([], ["fqdn:intranet.example"]))


def test_service_ranges():
    assert SvcSet.of([(6, 1, 1024)]).covers(SvcSet.of([(6, 443, 443)]))
    assert not SvcSet.of([(6, 1, 1024)]).covers(SvcSet.of([(17, 53, 53)]))
    assert SvcSet(any=True).covers(SvcSet.of([(17, 53, 53)]))


def test_restricted_earlier_rule_does_not_cover():
    users = _rule(extra={"users": Tokens.of(["corp\\finance"])})
    everyone = _rule()
    assert not users.covers(everyone) and everyone.covers(users)


def test_disabled_and_unmodelled_rules_are_left_out():
    rb = RuleBase("t", [_rule(label="a", action="deny", enabled=False), _rule(label="b"), _rule(label="c", unmodelled="negated match"),
                        _rule(label="d", dst="10.0.0.1")])
    pairs = [(c.later.label, c.earlier.label) for c in coverage(rb)]
    assert pairs == [("d", "b")]


# --------------------------------------------------------------------------- Cisco ASA
def test_asa_rulebase_findings():
    f = _findings("asa-rulebase.txt")
    (sh,) = _ids(f, "ASA-024")
    assert len(sh.evidence) == 1 and "OUTSIDE_IN line 32" in sh.evidence[0] and "line 31" in sh.evidence[0]
    (red,) = _ids(f, "ASA-025")
    assert ["line 36" in red.evidence[0], "line 38" in red.evidence[1]] == [True, True]
    (exp,) = _ids(f, "ASA-026")
    assert [e.split(" (")[0] for e in exp.evidence] == ["OUTSIDE_IN line 33", "OUTSIDE_IN line 34", "OUTSIDE_IN line 37"]
    assert "telnet" in exp.evidence[0] and "rdp" in exp.evidence[1]
    (unused,) = _ids(f, "ASA-027")
    assert unused.evidence == ["object network UNUSED-HOST", "object-group service OLD-UNUSED tcp"]


def test_asa_object_repeated_for_nat_keeps_its_address():
    raw = ("object network SRV\n host 10.1.1.5\nobject network SRV\n nat (inside,outside) static 198.51.100.5\n"
           "access-list A extended deny ip any any\naccess-list A extended permit tcp any object SRV eq 443\naccess-group A in interface outside\n")
    (rb,) = asa.build(raw)
    assert rb.rules[1].dst.describe() == "10.1.1.5" and shadowed([rb])
    assert asa.unused_objects(raw) == []


def test_asa_unbound_acl_is_not_reported_for_exposure():
    raw = "access-list VPN extended permit tcp any host 10.1.1.1 eq telnet\n"
    assert exposed_services(asa.build(raw)) == []


def test_asa_hardened_fixture_has_no_rulebase_conflicts():
    f = audit_config(parse_config((VENDORS / "asa-hardened.txt").read_text(), "asa-hardened.txt"))
    assert not _ids(f, "ASA-024") and not _ids(f, "ASA-026")


# --------------------------------------------------------------------------- PAN-OS
def test_panos_rulebase_findings():
    f = _findings("panos-rulebase.set")
    assert [e.split(" (")[0] for e in _ids(f, "PANOS-019")[0].evidence] == ["rule 'allow-web'"]
    assert [e.split(" (")[0] for e in _ids(f, "PANOS-020")[0].evidence] == ["rule 'admin-pc-ssh'", "rule 'https-only'", "rule 'finance-users'"]
    assert "covered by later rule 'everyone'" in _ids(f, "PANOS-020")[0].evidence[2]      # v2.5: redundant to a later, broader rule
    assert [e.split(" (")[0] for e in _ids(f, "PANOS-021")[0].evidence] == ["rule 'allow-telnet'", "rule 'wide-ports'"]
    assert _ids(f, "PANOS-022")[0].evidence == ["address unused-host", "service unused-svc"]


def test_panos_typed_and_exported_forms_agree():
    typed = (FIX / "panos-rulebase.set").read_text()
    lines = []
    for line in typed.splitlines():
        head = "set rulebase security rules "
        if not line.startswith(head) or line.endswith("disabled yes"):
            lines.append(line)
            continue
        name, rest = line[len(head):].split(" ", 1)
        toks = rest.split()
        keys = {"from", "to", "source", "destination", "application", "service", "action", "source-user"}
        cur = []
        for t in toks:
            if t in keys and cur:
                lines.append(f"{head}{name} {' '.join(cur)}")
                cur = []
            cur.append(t)
        lines.append(f"{head}{name} {' '.join(cur)}")
    exported = "\n".join(lines)
    a = [r.describe() for rb in panos.build(typed) for r in rb.rules]
    b = [r.describe() for rb in panos.build(exported) for r in rb.rules]
    assert a == b and len(a) == 11


def test_panos_hardened_fixture_has_no_rulebase_conflicts():
    f = audit_config(parse_config((VENDORS / "panos-hardened.set").read_text(), "panos-hardened.set"))
    assert not _ids(f, "PANOS-019") and not _ids(f, "PANOS-021")


# --------------------------------------------------------------------------- FortiGate
def test_fortigate_rulebase_findings():
    f = _findings("fortigate-rulebase.conf")
    assert [x.section for x in _ids(f, "FGT-014")] == ["policy 11"]
    assert [x.section for x in _ids(f, "FGT-015")] == ["policy 14", "policy 16", "policy 17", "policy 12"]   # 12: redundant to later 15 (v2.5)
    assert [x.section for x in _ids(f, "FGT-016")] == ["policy 12", "policy 15"]
    assert "Earlier policy ID: 10" in _ids(f, "FGT-014")[0].evidence[0]


def test_fortigate_policy_without_action_denies():
    cfg = parse_config((FIX / "fortigate-rulebase.conf").read_text(), "f.conf")
    rules = fortios.build(cfg)[0].rules
    assert rules[0].action == "deny" and rules[1].action == "allow"


def test_fortigate_name_based_shadow_is_not_reported_twice():
    text = """config firewall policy
 edit 1
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "all"
  set dstaddr "all"
  set action accept
  set schedule "always"
  set service "ALL"
 next
 edit 2
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "all"
  set dstaddr "all"
  set action deny
  set schedule "always"
  set service "HTTPS"
 next
end
"""
    f = audit_config(parse_config(text, "fw.conf"))
    assert [x.section for x in _ids(f, "FGT-010")] == ["policy 2"]
    assert not _ids(f, "FGT-014") and not _ids(f, "FGT-015")


# --------------------------------------------------------------------------- scale
def test_large_asa_acl_is_fast():
    rng = random.Random(1)
    lines = [f"access-list BIG extended {rng.choice(['permit', 'deny'])} tcp 10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.0 255.255.255.0 "
             f"host 172.16.{rng.randint(0, 255)}.{rng.randint(1, 254)} eq {rng.choice([22, 80, 443, 3389])}" for _ in range(4000)]
    raw = "\n".join(lines + ["access-list BIG extended deny ip any any", "access-group BIG in interface outside"])
    t = time.perf_counter()
    bases = asa.build(raw)
    shadowed(bases), redundant(bases), exposed_services(bases)
    assert time.perf_counter() - t < 5
    assert summary(bases)["rules"] == 4001


@pytest.mark.parametrize("name", ["asa-rulebase.txt", "panos-rulebase.set", "fortigate-rulebase.conf"])
def test_rulebase_fixtures_pass_corpus_harness(name, tmp_path):
    from app import corpus
    d = tmp_path / "c"
    d.mkdir()
    (d / name).write_text((FIX / name).read_text())
    assert corpus.main([str(d)]) == 0


def test_panos_dynamic_group_resolves_by_tag():
    from app.rulebase.panos import tag_filter_matches
    assert tag_filter_matches("'tagA' and tag1", {"tagA", "tag1"}) is True
    assert tag_filter_matches("'tagA' and tag1", {"tagA"}) is False
    assert tag_filter_matches("tag1 or (tag2 and tag3)", {"tag2", "tag3"}) is True
    assert tag_filter_matches("tag1 and", {"tag1"}) is None
    raw = ("set address a1 ip-netmask 10.0.0.1\nset address a1 tag [ web prod ]\nset address a2 ip-netmask 10.0.0.2\nset address a2 tag [ web ]\n"
           "set address-group web-prod dynamic filter \"'web' and 'prod'\"\n"
           "set rulebase security rules r1 from any to any source any destination web-prod application any service any action allow\n")
    assert panos.unused_objects(raw) == [("address a2", 3)]
    (rb,) = panos.build(raw)
    assert "10.0.0.1" in rb.rules[0].dst.describe() and "dynamic-group:web-prod" in rb.rules[0].dst.tokens
