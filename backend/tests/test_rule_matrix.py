"""Positive / negative test for every rule that lacked a dedicated test, plus a guard that keeps it that way."""
import pathlib

import pytest

from app.parser import parse_config
from app.rules import audit_config


def fired(rule_id, text, name="cisco-r.cfg"):   # fragments: the filename is the platform hint
    return [f for f in audit_config(parse_config(text, name)) if f.rule_id == rule_id]


TRAFFIC = "hostname R1\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\n ip access-group T in\nip access-list extended T\n{aces}\n"
NEUTRAL = " permit tcp host 10.2.2.2 host 10.1.1.1 eq 7701 log\n deny ip any any log"
FGT = "config system global\n set hostname FW\nend\n"

CASES = [
    # rule, must fire, must not fire
    ("CISCO-003", "snmp-server community Xk29Lq0v8Zr2Wm RO 10", "snmp-server group G v3 priv"),
    ("CISCO-006", "hostname R1", "hostname R1\nlogging host 10.0.0.5"),
    ("CISCO-007", "hostname R1", "hostname R1\nntp server 10.0.0.1"),
    ("CISCO-009", "ip access-list standard MGMT\n permit any\nline vty 0 4\n access-class MGMT in",
                  "ip access-list standard MGMT\n permit 10.0.0.0 0.0.0.255\nline vty 0 4\n access-class MGMT in"),
    ("CISCO-015", "hostname R1", "hostname R1\naaa new-model"),
    ("CISCO-030", "line vty 0 4\n password 7 0822455D0A16\n login", "aaa new-model\nline vty 0 4\n password 7 0822455D0A16\n login"),
    ("CISCO-031", "username bob password 0 Abcdefgh1234", "username bob secret 9 $9$abcdefgh"),
    ("CISCO-032", "enable secret 5 $1$abcd$efgh", "enable secret 9 $9$abcdefgh"),
    ("CISCO-041", "no logging on", "logging on"),
    ("CISCO-052", "ip dhcp snooping", "ip dhcp snooping\nip arp inspection vlan 10"),
    ("CISCO-053", "line vty 0 4\n transport input ssh", "login block-for 120 attempts 3 within 60\nline vty 0 4\n transport input ssh"),
    ("CISCO-054", "aaa new-model", "aaa new-model\naaa authorization exec default local"),
    ("CISCO-058", TRAFFIC.format(aces=" permit tcp any host 10.1.1.1 eq 443\n permit ip any any"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-059", TRAFFIC.format(aces=" permit tcp any host 10.1.1.1 eq 7701"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-060", TRAFFIC.format(aces=" permit tcp host 10.2.2.2 any eq 7701"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-061", TRAFFIC.format(aces=" permit ip host 10.2.2.2 host 10.1.1.1"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-062", TRAFFIC.format(aces=" permit tcp 10.2.0.0 0.0.255.255 host 10.1.1.1 eq 22"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-063", TRAFFIC.format(aces=" permit tcp host 10.2.2.2 host 10.1.1.1 eq telnet"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-064", TRAFFIC.format(aces=" permit tcp host 10.2.2.2 host 10.1.1.1 eq 445"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-084", TRAFFIC.format(aces=" permit tcp host 10.2.2.2 host 10.1.1.1 eq chargen"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-065", TRAFFIC.format(aces=" permit tcp host 10.2.2.2 host 10.1.1.1 eq 7701\n deny ip any any"), TRAFFIC.format(aces=" permit tcp host 10.2.2.2 host 10.1.1.1 eq 7701 log\n deny ip any any log")),
    ("CISCO-066", TRAFFIC.format(aces=" permit tcp host 10.2.2.2 host 10.1.1.1 eq 7701 log"), TRAFFIC.format(aces=NEUTRAL)),
    ("CISCO-067", "ip access-list extended X\n permit tcp 10.9.35.8 0.0.0.18 host 10.1.1.1 eq 7701",
                  "ip access-list extended X\n permit tcp 10.9.35.0 0.0.0.15 host 10.1.1.1 eq 7701"),
    ("CISCO-068", "ip access-list standard 60\n permit 10.12.0.0 0.0.255.255\nline vty 0 4\n access-class 60 in",
                  "ip access-list standard 60\n permit 10.12.1.0 0.0.0.15\nline vty 0 4\n access-class 60 in"),
    ("CISCO-069", "interface Gi0/1\n ip address 10.0.0.1 255.255.255.0", "interface Gi0/1\n ip address 10.0.0.1 255.255.255.0\n shutdown"),
    ("CISCO-070", "ntp server 10.0.0.1\nntp access-group query-only 5", "ntp server 10.0.0.1\nntp access-group serve-only 5"),
    ("CISCO-071", "line vty 0 4\n transport output all", "line vty 0 4\n transport output ssh"),
    ("CISCO-072", "username bob secret 9 $9$abcdefgh", "aaa local authentication attempts max-fail 3\nusername bob secret 9 $9$abcdefgh"),
    ("CISCO-073", "username bob secret 9 $9$abcdefgh",
                  "aaa common-criteria policy P\n min-length 12\nusername bob common-criteria-policy P secret 9 $9$abcdefgh"),
    ("CISCO-074", "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 password short1",
                  "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 password Very#Long#Key#2026xyz"),
    ("CISCO-075", "tacacs-server key 7 0822455D0A16", "tacacs-server key 6 ZGVmYXVsdGtleWFlcw"),
    ("CISCO-076", "snmp-server community Xk29Lq0v8Zr2Wm RO 10", "snmp-server community Xk29Lq0v8Zr2Wm view V RO 10"),
    ("CISCO-077", "snmp-server community Xk29Lq0v8Zr2Wm RW 10", "snmp-server community Xk29Lq0v8Zr2Wm RW 10\nsnmp-server tftp-server-list 20"),
    ("CISCO-078", "snmp-server community public RO 10", "snmp-server community Xk29#Lq0v8Zr2Wm RO 10"),
    ("CISCO-079", "banner motd ^C Authorised use only ^C", "banner motd ^C Authorised use only ^C\nbanner exec ^C Change control applies ^C"),
    ("CISCO-080", "interface Loopback100\n no ip address", "interface Loopback100\n no ip address\n shutdown"),
    ("CISCO-081", "interface Gi0/1\n ip address 10.0.0.1 255.255.255.0\n ip authentication key-chain eigrp 900 K\nkey chain K\n key 1\n  key-string 7 0822455D0A16",
                  "router eigrp 900\n network 10.0.0.0\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\n ip authentication key-chain eigrp 900 K\nkey chain K\n key 1\n  key-string 7 0822455D0A16"),
    ("CISCO-082", "route-map RM permit 10\n match ip address NOPE\nrouter bgp 1\n neighbor 10.0.0.2 route-map RM in",
                  "ip access-list standard NOPE\n permit 10.0.0.0 0.0.0.255\nroute-map RM permit 10\n match ip address NOPE\nrouter bgp 1\n neighbor 10.0.0.2 route-map RM in"),
    ("CISCO-083", "route-map RM permit 10", "route-map RM permit 10\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 route-map RM in"),
    ("FGT-002", FGT + 'config system snmp community\n edit 1\n  set name "public"\n next\nend', FGT + 'config system snmp user\n edit "u1"\n next\nend'),
]


@pytest.mark.parametrize("rule_id,positive,negative", CASES, ids=[c[0] for c in CASES])
def test_rule_fires_and_does_not_fire(rule_id, positive, negative):
    name = "fw.conf" if rule_id.startswith("FGT") else "cisco-r.cfg"
    assert fired(rule_id, "hostname R1\n" + positive if not positive.startswith(("hostname", "config")) else positive, name), f"{rule_id} should fire"
    assert not fired(rule_id, "hostname R1\n" + negative if not negative.startswith(("hostname", "config")) else negative, name), f"{rule_id} should not fire"


def test_unbound_and_route_filter_acls_are_not_traffic_filters():
    unbound = "hostname R1\nip access-list extended T\n permit ip any any\n"
    assert not fired("CISCO-058", unbound) and fired("CISCO-013", unbound)
    route = "hostname R1\nip access-list standard RF\n 10 permit 10.0.0.0 0.0.0.255\n 20 permit any\nrouter eigrp 1\n network 10.0.0.0\n distribute-list RF in\n"
    assert not any(fired(r, route) for r in ("CISCO-009", "CISCO-058", "CISCO-059", "CISCO-013"))


def test_object_groups_are_resolved_for_service_and_redundancy_checks():
    cfg = TRAFFIC.format(aces=" permit object-group SVC object-group SRC host 10.1.1.1\n permit tcp host 10.5.5.5 host 10.1.1.1 eq 445") + \
          "object-group service SVC\n tcp eq 445\n tcp-udp range 135 139\nobject-group network SRC\n host 10.5.5.5\n 10.6.0.0 255.255.0.0\n"
    assert fired("CISCO-064", cfg)
    redundant = fired("CISCO-012", cfg)
    assert redundant and "is covered by" in " ".join(redundant[0].evidence)


def test_secrets_are_never_echoed():
    text = "hostname R1\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n neighbor 10.0.0.2 password 7 0822455D0A16\n"
    blob = " ".join(" ".join(f.evidence) + f.description for f in audit_config(parse_config(text, "r.cfg")))
    from app.cisco_mgmt_rules import decode_type7
    assert decode_type7("0822455D0A16") not in blob and "0822455D0A16" not in blob


def test_every_builtin_rule_has_a_dedicated_test():
    from app.profiles import BUILTIN_RULES
    corpus = "".join(p.read_text() for p in pathlib.Path(__file__).parent.glob("test_*.py") if p.name != "test_reference_router.py")
    missing = sorted(r for r in BUILTIN_RULES if f'"{r}"' not in corpus)
    assert not missing, f"rules without a test: {missing}"
