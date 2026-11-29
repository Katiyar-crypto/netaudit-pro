"""Audit profile management and safe, literal custom checks."""
from __future__ import annotations
import re
from .database import db
from .models import Finding
from .redaction import redact_line

# Scope/parsing notices are never filtered out by a profile: they explain what was NOT assessed.
ALWAYS_REPORTED_PREFIX = "GEN-"

BUILTINS = [
    {"profile_id":"default","name":"Default Network Baseline","description":"All built-in checks with default severities.",
     "config":{"all_rules":True,"enabled_rules":[],"severity_overrides":{},"custom_checks":[]}},
    {"profile_id":"production","name":"Production Network","description":"Production-focused management, access-control and monitoring checks.",
     "config":{"all_rules":False,"enabled_rules":["CISCO-001","CISCO-002","CISCO-003","CISCO-006","CISCO-007","CISCO-009","CISCO-010",
       "FGT-001","FGT-002","FGT-003","FGT-004","FGT-005","FGT-007","FGT-008"],
       "severity_overrides":{"CISCO-001":"Critical","CISCO-002":"Critical","FGT-001":"Critical","FGT-003":"High"},
       "custom_checks":[]}},
    {"profile_id":"dmz","name":"DMZ Perimeter","description":"Perimeter and exposed-service focused checks.",
     "config":{"all_rules":False,"enabled_rules":["CISCO-001","CISCO-002","CISCO-003","CISCO-009","CISCO-010",
       "FGT-001","FGT-002","FGT-003","FGT-007","FGT-008","FGT-009","FGT-010","FGT-014","FGT-016"],
       "severity_overrides":{"CISCO-001":"Critical","CISCO-002":"Critical","FGT-001":"Critical","FGT-003":"Critical"},
       "custom_checks":[]}},
    {"profile_id":"internal","name":"Internal Network","description":"Internal segmentation, logging and configuration hygiene.",
     "config":{"all_rules":False,"enabled_rules":["CISCO-003","CISCO-004","CISCO-005","CISCO-006","CISCO-007","CISCO-008","CISCO-009","CISCO-010",
       "FGT-002","FGT-003","FGT-004","FGT-005","FGT-006","FGT-007","FGT-009","FGT-011","FGT-012","FGT-013"],
       "severity_overrides":{"CISCO-006":"High","FGT-004":"High"},
       "custom_checks":[]}},
]
# Keep the focused presets current as the Cisco control library grows.
EXTENDED_CISCO_RULES = [f"CISCO-{number:03d}" for number in range(22, 85)]
# The base presets also need the v1.6.1 ACL/management rules that sit below CISCO-022.
EXTENDED_CISCO_RULES += ["CISCO-009", "CISCO-011", "CISCO-012", "CISCO-013", "CISCO-014"]
for _profile in BUILTINS:
    if _profile["profile_id"] != "default":
        _profile["config"]["enabled_rules"] = sorted(
            set(_profile["config"].get("enabled_rules", [])) | set(EXTENDED_CISCO_RULES)
        )

SEVERITIES={"Critical","High","Medium","Low","Informational"}
BUILTIN_RULES={
"CISCO-001","CISCO-002","CISCO-003","CISCO-004","CISCO-005","CISCO-006","CISCO-007","CISCO-008",
"CISCO-009","CISCO-010","CISCO-011","CISCO-012","CISCO-013","CISCO-014","CISCO-015","CISCO-016",
"CISCO-017","CISCO-018","CISCO-019","CISCO-020","CISCO-021","CISCO-022","CISCO-023","CISCO-024","CISCO-025","CISCO-026","CISCO-027","CISCO-028","CISCO-029","CISCO-030","CISCO-031","CISCO-032","CISCO-033","CISCO-034","CISCO-035","CISCO-036","CISCO-037","CISCO-038","CISCO-039","CISCO-040","CISCO-041","CISCO-042","CISCO-043","CISCO-044","CISCO-045","CISCO-046","CISCO-047","CISCO-048","CISCO-049","CISCO-050","CISCO-051","CISCO-052","CISCO-053","CISCO-054","CISCO-055","CISCO-056","CISCO-057",
"CISCO-058","CISCO-059","CISCO-060","CISCO-061","CISCO-062","CISCO-063","CISCO-064","CISCO-065","CISCO-066","CISCO-067","CISCO-068","CISCO-069","CISCO-070","CISCO-071","CISCO-072","CISCO-073","CISCO-074","CISCO-075","CISCO-076","CISCO-077","CISCO-078","CISCO-079","CISCO-080","CISCO-081","CISCO-082","CISCO-083","CISCO-084","CISCO-085","CISCO-086","CISCO-087",
"FGT-001","FGT-002","FGT-003","FGT-004","FGT-005","FGT-006","FGT-007","FGT-008",
"FGT-009","FGT-010","FGT-011","FGT-012","FGT-013","FGT-014","FGT-015","FGT-016","FGT-017","FGT-018","FGT-019","FGT-020"}


def _pack_rule_ids() -> set[str]:
    from .packs import packs
    return {r.id for p in packs().values() for r in p.rules}


BUILTIN_RULES |= _pack_rule_ids()

def seed_profiles():
    # Built-in profiles are application-managed and read-only in the UI.
    # Upsert them on startup so existing installations receive new rule IDs.
    for p in BUILTINS:
        db.save_profile(p["profile_id"],p["name"],p["description"],p["config"],True)

def validate_profile(data, profile_id=None):
    if not isinstance(data,dict): raise ValueError("Profile body must be an object.")
    name=str(data.get("name","")).strip()
    description=str(data.get("description","")).strip()
    config=data.get("config",{})
    if not name or len(name)>80: raise ValueError("Profile name is required and must be at most 80 characters.")
    if len(description)>500: raise ValueError("Description must be at most 500 characters.")
    if not isinstance(config,dict): raise ValueError("config must be an object.")
    enabled=config.get("enabled_rules",[])
    all_rules=config.get("all_rules", not bool(enabled))
    if not isinstance(all_rules,bool): raise ValueError("all_rules must be true or false.")
    overrides=config.get("severity_overrides",{})
    checks=config.get("custom_checks",[])
    if not isinstance(enabled,list) or len(enabled)>len(BUILTIN_RULES) or any(x not in BUILTIN_RULES for x in enabled):
        raise ValueError("enabled_rules must contain known built-in rule IDs only.")
    if not isinstance(overrides,dict) or any(k not in BUILTIN_RULES or v not in SEVERITIES for k,v in overrides.items()):
        raise ValueError("severity_overrides contains an unknown rule or severity.")
    if not isinstance(checks,list) or len(checks)>30:
        raise ValueError("custom_checks must be a list of at most 30 checks.")
    clean=[]
    seen_ids=set()
    for i,c in enumerate(checks):
        if not isinstance(c,dict): raise ValueError("Each custom check must be an object.")
        cid=str(c.get("id",f"CUSTOM-{i+1:03d}")).strip()
        title=str(c.get("title","")).strip()
        match=str(c.get("match_text",""))
        severity=c.get("severity","Medium")
        if not re.fullmatch(r"CUSTOM-[A-Za-z0-9_-]{1,24}",cid): raise ValueError("Custom check IDs must start with CUSTOM-.")
        if cid in seen_ids: raise ValueError("Custom check IDs must be unique within a profile.")
        seen_ids.add(cid)
        if not title or len(title)>100 or not match or len(match)>300:
            raise ValueError("Custom check title and literal match_text are required (maximum 300 characters).")
        if severity not in SEVERITIES: raise ValueError("Invalid custom check severity.")
        clean.append({"id":cid,"title":title,"match_text":match,"severity":severity,
                      "category":str(c.get("category","Custom Configuration")).strip()[:80],
                      "description":str(c.get("description","Literal configuration pattern matched."))[:500],
                      "impact":str(c.get("impact","Review the matched configuration."))[:500],
                      "recommendation":str(c.get("recommendation","Validate and remediate according to policy."))[:500]})
    return {"name":name,"description":description,
            "config":{"all_rules":all_rules,"enabled_rules":list(dict.fromkeys(enabled)),
                      "severity_overrides":overrides,"custom_checks":clean}}

def apply_profile(profile, parsed, findings):
    cfg=profile["config"]
    enabled=cfg.get("enabled_rules",[])
    if not cfg.get("all_rules", not bool(enabled)):
        findings=[f for f in findings if f.rule_id in enabled or f.rule_id.startswith(ALWAYS_REPORTED_PREFIX)]
    overrides=cfg.get("severity_overrides",{})
    findings=[f.model_copy(update={"severity":overrides.get(f.rule_id,f.severity)}) for f in findings]
    raw=parsed.raw.lower()
    for check in cfg.get("custom_checks",[]):
        if check["match_text"].lower() in raw:
            findings.append(Finding(rule_id=check["id"],title=check["title"],severity=check["severity"],
                category=check["category"],description=check["description"],impact=check["impact"],
                recommendation=check["recommendation"],
                evidence=[redact_line(line.strip()) for line in parsed.lines if check["match_text"].lower() in line.lower()][:8],
                section="custom check"))
    return findings
