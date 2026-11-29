"""Transparent, version-aware NetAudit baseline profiles.

These are original NetAudit checks with indicative CIS alignment. They are
not a reproduction of paid CIS Benchmark content and do not certify compliance.
"""
from __future__ import annotations

PROFILES = {
    "NETAUDIT-CISCO-IOS-BASELINE-1.0": {
        "name": "NetAudit Cisco IOS Security Baseline",
        "vendor": "Cisco IOS",
        "version_scope": "Cisco IOS / IOS XE; version-specific applicability must be confirmed by assessor",
        "controls": [
            {"id":"IOS-MGMT-01","title":"Disable Telnet on VTY","rule_id":"CISCO-001","cis":"CIS Cisco IOS Benchmark alignment: remote administration"},
            {"id":"IOS-MGMT-02","title":"Disable cleartext HTTP management","rule_id":"CISCO-002","cis":"CIS Cisco IOS Benchmark alignment: secure management"},
            {"id":"IOS-MON-01","title":"Avoid plaintext SNMP community strings","rule_id":"CISCO-003","cis":"CIS Cisco IOS Benchmark alignment: SNMP hardening"},
            {"id":"IOS-LOG-01","title":"Configure remote logging","rule_id":"CISCO-006","cis":"CIS Cisco IOS Benchmark alignment: logging"},
            {"id":"IOS-TIME-01","title":"Configure trusted NTP","rule_id":"CISCO-007","cis":"CIS Cisco IOS Benchmark alignment: time synchronization"},
            {"id":"IOS-ACL-01","title":"Interface ACLs do not permit all traffic","rule_id":"CISCO-058","cis":"CIS Cisco IOS Benchmark alignment: access control"},
            {"id":"IOS-VTY-01","title":"Restrict inbound VTY access","rule_id":"CISCO-010","cis":"CIS Cisco IOS Benchmark alignment: management-plane restriction"},
        ],
    },
    "NETAUDIT-FORTIGATE-BASELINE-1.0": {
        "name": "NetAudit FortiGate Security Baseline",
        "vendor": "Fortinet FortiGate",
        "version_scope": "FortiOS; version-specific applicability must be confirmed by assessor",
        "controls": [
            {"id":"FGT-MGMT-01","title":"Restrict insecure administrative access","rule_id":"FGT-001","cis":"CIS FortiGate Benchmark alignment: administrative access"},
            {"id":"FGT-MON-01","title":"Avoid plaintext SNMP community strings","rule_id":"FGT-002","cis":"CIS FortiGate Benchmark alignment: SNMP hardening"},
            {"id":"FGT-POL-01","title":"Review overly broad firewall policies","rule_id":"FGT-003","cis":"CIS FortiGate Benchmark alignment: firewall policy scope"},
            {"id":"FGT-LOG-01","title":"Configure centralized logging","rule_id":"FGT-004","cis":"CIS FortiGate Benchmark alignment: logging"},
            {"id":"FGT-TIME-01","title":"Configure NTP","rule_id":"FGT-005","cis":"CIS FortiGate Benchmark alignment: time synchronization"},
            {"id":"FGT-POL-02","title":"Document accepted firewall policies","rule_id":"FGT-006","cis":"CIS FortiGate Benchmark alignment: policy governance"},
            {"id":"FGT-POL-03","title":"Enable traffic logging on accepted policies","rule_id":"FGT-007","cis":"CIS FortiGate Benchmark alignment: traffic logging"},
            {"id":"FGT-POL-04","title":"Avoid always-on accept-all policies","rule_id":"FGT-008","cis":"CIS FortiGate Benchmark alignment: least privilege"},
            {"id":"FGT-OBJ-01","title":"Review duplicate firewall policies","rule_id":"FGT-009","cis":"CIS FortiGate Benchmark alignment: policy hygiene"},
            {"id":"FGT-OBJ-02","title":"Review potentially shadowed policies","rule_id":"FGT-010","cis":"CIS FortiGate Benchmark alignment: policy order"},
            {"id":"FGT-OBJ-03","title":"Review unreferenced objects","rule_id":"FGT-011","cis":"CIS FortiGate Benchmark alignment: configuration hygiene"},
        ],
    },
}

def available_profiles():
    return [{"profile_id": key, "name": p["name"], "vendor": p["vendor"],
             "version_scope": p["version_scope"], "control_count": len(p["controls"]),
             "disclaimer": "NetAudit-authored checks with indicative CIS alignment; not an official CIS Benchmark."}
            for key,p in PROFILES.items()]

def evaluate_device(device, enabled_rules=None, all_rules=True):
    profile = next((p for p in PROFILES.values() if p["vendor"] == device.vendor), None)
    if not profile:
        return {"profile_id": None, "name": "No matching profile", "applicable": 0,
                "passed": 0, "failed": 0, "not_assessed": 0, "score": None, "controls": []}
    if not all_rules:
        allowed=set(enabled_rules or [])
        profile_controls=[c for c in profile["controls"] if c["rule_id"] in allowed]
    else:
        profile_controls=profile["controls"]
    failed_ids = {f.rule_id for f in device.findings}
    # v1.6.1: take each control's status from the coverage engine when available, so a control whose
    # feature is absent is "Not Applicable" and a partially automated one is "Manual Review" - never "Pass".
    coverage_status = {}
    for item in getattr(device, "coverage", None) or []:
        if item.get("rule_id") and item["rule_id"] not in coverage_status:
            coverage_status[item["rule_id"]] = item["status"]
    controls=[]
    passed=failed=not_applicable=manual=0
    for c in profile_controls:
        status = coverage_status.get(c["rule_id"]) or ("Fail" if c["rule_id"] in failed_ids else "Pass")
        if c["rule_id"] in failed_ids:
            status = "Fail"
        if status == "Fail": failed += 1
        elif status == "Pass": passed += 1
        elif status == "Not Applicable": not_applicable += 1
        else: manual += 1
        controls.append({**c, "status": status, "evidence_rule_id": c["rule_id"] if status == "Fail" else None})
    total=passed+failed
    return {"profile_id": next(k for k,v in PROFILES.items() if v is profile),
            "name":profile["name"],"version_scope":profile["version_scope"],
            "applicable":total,"passed":passed,"failed":failed,
            "not_applicable":not_applicable,"manual_review":manual,
            "not_assessed":len(profile["controls"])-len(profile_controls),
            "score":round(passed/total*100) if total else None,"controls":controls,
            "disclaimer":"Statuses come from the control coverage engine: Pass requires the control to apply and its automated check to pass; Not Applicable and Manual Review are never counted as passes."}

def evaluate_audit(devices, enabled_rules=None, all_rules=True):
    result={}
    for device in devices:
        result[device.filename] = evaluate_device(device, enabled_rules, all_rules)
    return result
