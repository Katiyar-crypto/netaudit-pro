"""CIS Arista EOS Benchmark v1.0.0 checks (CIS marks every recommendation Manual; most are decidable from the configuration)."""
from __future__ import annotations

import re

from ..packs.base import Ctx, child
from .engine import FAIL, MANUAL, NA, PASS, absent, all_of, custom, manual, present, rules, when

EOS = "Arista EOS"


def _block_has(header: str, rx: str, need: str, missing_block: str = FAIL):
    def f(e):
        b = e.ctx.blocks(header)
        if not b:
            return (missing_block, f"No '{header.strip('^$').replace(chr(92) + 's*', '')}' section", [])
        hit = child(b[0][1], rx)
        return (PASS, f"{b[0][0][0]}: {hit[0]}", [hit]) if hit else (FAIL, f"{b[0][0][0]}: {need} not configured", [b[0][0]])
    return f


def _mgmt_vrf(e):
    vrfs = e.ctx.values(r"^vrf instance\s+(\S+)")
    mgmt = [(h, k) for h, k in e.ctx.blocks(r"^interface Management\S*") if child(k, r"^vrf\s+\S+")]
    return (PASS, f"Management interface in VRF {child(mgmt[0][1], r'^vrf')[0].split()[-1]}", [mgmt[0][0]]) if vrfs and mgmt else \
        (FAIL, "No management VRF applied to a Management interface", [])


def _vlan1(e):
    suspended = any(child(k, r"^state suspend\s*$") for _, k in e.ctx.blocks(r"^vlan 1\s*$"))
    trunks = [h for h in e.ctx.find(r"^\s+switchport trunk allowed vlan\s+(\S+)") if re.search(r"(^|,|\s)1(,|-|$)", h[0].split()[-1])]
    if not suspended:
        return (FAIL, "VLAN 1 is not suspended", [])
    return (FAIL, "VLAN 1 is allowed on trunk(s)", trunks[:5]) if trunks else (PASS, "VLAN 1 suspended and not trunked", [])


def _password_policy(e):
    pols = e.ctx.blocks(r"^\s*password policy\s+\S+")
    applied = e.ctx.find(r"^\s+password policy\s+\S+\s*$")
    if not e.ctx.has(r"^\s*password policy\s+\S+"):
        return (FAIL, "No password policy is defined", [])
    return (PASS, "Password policy defined and applied", applied[:1]) if applied else (MANUAL, "Password policy defined; confirm it is applied under management security", [])


def _bgp(e):
    out, n = [], 0
    for (h, _), kids in e.ctx.blocks(r"^router bgp\s+\d+"):
        texts = [t for t, _ in kids]
        for t, ln in kids:
            m = re.match(r"^neighbor\s+(\S+)\s+remote-as\s", t)
            if not m:
                continue
            n += 1
            grp = next((x.split()[3] for x in texts if re.match(rf"^neighbor\s+{re.escape(m.group(1))}\s+peer group\s+\S+", x)), None)
            if not any(re.match(rf"^neighbor\s+({re.escape(m.group(1))}{'|' + re.escape(grp) if grp else ''})\s+password\s", x) for x in texts):
                out.append((t, ln))
    if not n:
        return (NA, "BGP is not configured", [])
    return (FAIL, f"{len(out)} of {n} BGP neighbor(s) without a password", out) if out else (PASS, f"All {n} BGP neighbors have a password", [])


def _ssh_vrf(e):
    lines, inside = [], False
    for t, _ in e.ctx.stmts:
        if t.startswith("management ssh"):
            inside = True
            continue
        if inside and t and not t[0].isspace() and t.strip() != "!":
            break
        if inside and t.strip() and t.strip() != "!":
            lines.append((len(t) - len(t.lstrip()), t.strip()))
    if not lines:
        return (FAIL, "SSH runs with defaults in the default VRF", [])
    base = min(i for i, _ in lines)
    direct = [x for i, x in lines if i == base]
    nested_on = any(x == "no shutdown" for i, x in lines if i > base)
    if "shutdown" in direct and any(x.startswith("vrf ") for x in direct) and nested_on:
        return (PASS, "SSH is shut down in the default VRF and enabled in a management VRF", [])
    return (FAIL, "SSH is not limited to the management VRF (default VRF not shut down)", [])


CHECKS = {
    "1.1.1.1": custom(_mgmt_vrf),
    "1.1.2": custom(lambda e: (PASS, "Control-plane ACL applied", e.ctx.find(r"^\s+ip access-group\s+\S+(\s+vrf\s+\S+)?\s+in")[:1])
                    if any(child(k, r"^ip access-group\s+\S+") for _, k in e.ctx.blocks(r"^system control-plane\s*$"))
                    else (MANUAL, "No custom control-plane ACL; the default ACL applies (confirm it is sufficient)", [])),
    "1.1.3": custom(lambda e: (PASS, "Control-plane policy map applied", []) if any(child(k, r"^service-policy input\s+\S+") for _, k in e.ctx.blocks(r"^system control-plane\s*$"))
                    else (MANUAL, "Default control-plane policy (copp-system-policy) applies; confirm it is sufficient", [])),
    "1.1.4": present(r"^ntp server\s"),
    "1.1.5": all_of(present(r"^ntp authentication-key\s+\d+"), present(r"^ntp trusted-key\s"), present(r"^ntp authenticate\s*$")),
    "1.1.6": present(r"^ip name-server\s"),
    "1.1.7": present(r"^logging (vrf \S+ )?host\s"),
    "1.1.8": custom(_vlan1),
    "1.1.9": when(r"^logging (vrf \S+ )?host\s", present(r"^logging (vrf \S+ )?host\s+\S+.*protocol tls\b", "logging host ... protocol tls"), "No syslog host"),
    "1.2": present(r"^\s+password encryption reversible aes-256-gcm\b"),
    "2.1.1": absent(r"allow-nopassword-remote-login\b"),
    "2.1.2": present(r"^enable (password|secret)\s"),
    "2.1.3": custom(_password_policy),
    "2.1.4": present(r"^no aaa root\s*$"),
    "2.3.1": custom(lambda e: (PASS, "Local users have explicit roles", []) if e.ctx.find(r"^username\s") and all(re.search(r"\brole\s+\S+", t) for t, _ in e.ctx.find(r"^username\s"))
                    else (FAIL, "Local user(s) without an explicit role", [h for h in e.ctx.find(r"^username\s") if not re.search(r"\brole\s", h[0])][:5])),
    "2.4.1": custom(_block_has(r"^management console\s*$", r"^idle-timeout\s+([1-9]|10)\s*$", "idle-timeout of 10 minutes or less")),
    "2.4.2": present(r"^username\s+\S+\s+.*\bsecret\s", "local emergency username with a secret"),
    "2.5.1": present(r"^(tacacs-server|radius-server) host\s"),
    "2.5.2": present(r"^aaa group server (tacacs\+|radius)\s+\S+"),
    "2.5.3": all_of(present(r"^aaa authentication login default group\s"), present(r"^aaa authorization exec default group\s"),
                    present(r"^aaa accounting commands all default\s|^aaa accounting exec default\s", "aaa accounting")),
    "2.6.1": custom(_ssh_vrf),
    "2.6.2": custom(_block_has(r"^management ssh\s*$", r"^idle-timeout\s+([1-9]|10)\s*$", "idle-timeout of 10 minutes or less")),
    "2.6.3": rules("EOS-015"),
    "2.7.1": when(r"^snmp-server\s", all_of(present(r"^no snmp-server vrf default\s*$"), present(r"^snmp-server vrf\s+\S+")), "SNMP is not configured"),
    "2.7.2": when(r"^snmp-server\s", absent(r"^snmp-server community\s"), "SNMP is not configured"),
    "2.7.3": when(r"^snmp-server\s", all_of(present(r"^snmp-server group \S+ v3 priv\b"), absent(r"^snmp-server group \S+ v3 (auth|noauth)\b")), "SNMP is not configured"),
    "2.9.1": present(r"^banner login\s*$"),
    "2.8": rules("EOS-001"),
    "2.9": rules("EOS-002"),
    "3.1.1": when(r"^router ospf\s", present(r"^\s+ip ospf authentication\b"), "OSPF is not configured"),
    "3.1.2": when(r"^router isis\s", present(r"^\s+isis authentication mode\b"), "IS-IS is not configured"),
    "3.2.1": custom(_bgp),
    "3.2.2": when(r"^router bgp\s", present(r"^\s+session shared-secret profile\s|^\s+neighbor \S+ password shared-secret profile\s", "TCP-AO shared-secret profile"),
                  "BGP is not configured"),
}

BENCHMARKS = [("eos", EOS, CHECKS, lambda f: True, lambda parsed: Ctx(parsed.raw))]
