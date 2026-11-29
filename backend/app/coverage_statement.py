"""Generate the coverage statement: what NetAudit assesses on each platform, and what it does not.

    python -m app.coverage_statement > ../docs/COVERAGE.md

The statement is built from the same catalogues the engine uses, so it cannot drift from the code.
"""
from __future__ import annotations

from collections import Counter

from . import __version__
from .coverage import CATALOGS, catalog_for
from .packs import packs
from .parser import CISCO_IOS, FORTIGATE
from .stig_checks import CHECKS

INPUTS = {
    CISCO_IOS: "show running-config / startup-config backup or terminal log; add 'show version' (and 'show inventory') for the exact build, model and serial",
    FORTIGATE: "full configuration backup (System > Configuration > Backup)",
}
VULN = {CISCO_IOS: "IOS (exact release) and IOS XE (exact build and ranges; a release train alone as potentially affected)", FORTIGATE: "FortiOS (exact and ranges)",
        "Cisco ASA": "exact build; NVD ranges as potentially affected", "Cisco NX-OS": "exact release (dotted or bracketed); NVD ranges and whole-train listings as potentially affected", "Juniper Junos": "exact release and ranges (R / S releases ordered)",
        "Palo Alto PAN-OS": "exact release and ranges, when 'show system info' (sw-version with hotfix) is in the file", "Arista EOS": "exact release and ranges"}
NOT_COVERED = {
    CISCO_IOS: "Wireless controller features, SD-WAN (vManage-managed) configuration, IOS XR.",
    FORTIGATE: "Security-profile content (IPS/AV/web filter settings), SD-WAN rules, FortiManager-managed policy packages.",
    "Cisco ASA": "Firepower (FTD/FMC) policy, AnyConnect profile content, object-group expansion inside ACLs, rule shadowing.",
    "Cisco NX-OS": "vPC/VXLAN/EVPN design checks, CoPP policy tuning, per-VDC differences.",
    "Juniper Junos": "Firewall-filter term analysis, routing-instance specifics, Junos OS Evolved differences, apply-groups inheritance.",
    "Palo Alto PAN-OS": "Panorama device-group inheritance (only rules present in the exported file are seen), NAT, decryption and profile content, rule shadowing.",
    "Arista EOS": "CloudVision-managed settings, MLAG/EVPN design checks, control-plane ACL content.",
}


def build() -> str:
    for vendor in packs():
        catalog_for(vendor)
    out = [f"# NetAudit Pro {__version__}: coverage statement", "",
           "What each platform is assessed for, generated from the engine's own check catalogues. A check that does not apply to a "
           "device (feature not configured) is reported as Not applicable; one marked *partial* reports Manual review instead of Pass "
           "when it finds nothing, because the configuration alone cannot prove compliance.", "",
           "| Platform | Checks | Partial | Vulnerability matching | Built-in DISA STIG checks |", "|---|---|---|---|---|"]
    platforms = [CISCO_IOS, FORTIGATE] + list(packs())
    for v in platforms:
        rows = [c for c in CATALOGS.get(v, []) if c[3]]
        rule_ids = {c[3] for c in rows}
        partial = {c[3] for c in rows if c[4] == "partial"}
        stig = f"{sum(1 for k in CHECKS if k.startswith('CISC-ND'))} NDM + {sum(1 for k in CHECKS if k.startswith('CISC-RT'))} RTR rules" if v == CISCO_IOS else "none yet"
        out.append(f"| {v} | {len(rule_ids)} | {len(partial)} | {VULN.get(v, '')} | {stig} |")
    out += ["", "## Input to collect per platform", ""]
    for v in platforms:
        pack = packs().get(v)
        out.append(f"- **{v}**: {pack.collection if pack else INPUTS[v]}.")
    out += ["", "## Not covered", "", "Configuration-only assessment cannot see runtime state (sessions, routing tables, hit counts), "
            "hardware or licence status, or settings held in management systems. Per platform:", ""]
    out += [f"- **{v}**: {NOT_COVERED[v]}" for v in platforms]
    from . import cis
    out += ["", "## CIS Benchmarks", "", "Each device is evaluated against the CIS Benchmark for its platform and release. NetAudit ships only "
            "recommendation numbers and profile levels; titles are read from the user's own copy of the benchmark PDF (Coverage and "
            "compliance > CIS Benchmark > Import). *Decided from the configuration* counts recommendations NetAudit can return Pass, Fail or "
            "Not applicable for; the rest are always Manual review. Some checks still return Manual review when the configuration does not "
            "show the setting (for example SNMPv3 users or RSA key sizes on Cisco).", "",
            "| Benchmark | Version | Applies to | Recommendations (L1 / L2) | CIS automated / manual | Decided from the configuration |", "|---|---|---|---|---|---|"]
    applies = {"iosxe17": "IOS XE 17.x (and unknown IOS XE releases)", "iosxe16": "IOS XE 16.x", "asa9": "ASA 9.x", "nxos": "NX-OS",
               "junos": "Junos", "panos11": "PAN-OS 11 (and unknown releases)", "panos10": "PAN-OS 10", "eos": "EOS",
               "fgt74": "FortiOS 7.4 and later (and unknown releases)", "fgt70": "FortiOS before 7.4"}
    for b in cis.registry().values():
        recs = b.recommendations
        decided = sum(1 for r in recs if not getattr(b.checks[r[0]], "manual_only", False))
        out.append(f"| {b.name} | {b.version} | {applies.get(b.key, b.vendor)} | {len(recs)} ({sum(r[1] == 1 for r in recs)} / {sum(r[1] == 2 for r in recs)}) | "
                   f"{sum(r[2] == 'A' for r in recs)} / {sum(r[2] == 'M' for r in recs)} | {decided} |")
    for v in platforms:
        rows = sorted({c[3]: c for c in CATALOGS.get(v, []) if c[3]}.values(), key=lambda c: c[3])
        pack = packs().get(v)
        sev = {r.id: r.severity for r in pack.rules} if pack else {}
        out += ["", f"## {v}", "", f"{len(rows)} checks by domain: " +
                ", ".join(f"{d} {n}" for d, n in Counter(c[1] for c in rows).most_common()) + ".", "",
                "| Check | Title | Domain | " + ("Severity | " if sev else "") + "Evaluation |",
                "|---|---|---|" + ("---|" if sev else "") + "---|"]
        out += [f"| {c[3]} | {c[2]} | {c[1]} | " + (f"{sev.get(c[3], '')} | " if sev else "") +
                ("automated" if c[4] == "implemented" else c[4]) + " |" for c in rows]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(build(), end="")
