"""NetAudit 2.0 assessment layer around the proven v1 rule functions.

What it adds, without changing what the rules detect:
  * rule families run in isolation: an exception in one family marks its rules ERROR instead of aborting the audit;
  * an explicit outcome for every rule of the device's platform (PASS, FAIL, NOT_APPLICABLE, MANUAL_REVIEW,
    NOT_ASSESSED, ERROR); absence of a finding is never reported as a pass unless the control catalog says the
    automated check is complete and applicable;
  * line numbers for evidence, located in the redacted text of the uploaded file;
  * a cross-audit fingerprint independent of the backup file name;
  * a transparent priority score.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass

from .cisco_acl_rules import audit_cisco_acls
from .cisco_extended import audit_cisco_extended
from .cisco_mgmt_rules import audit_cisco_management
from .cisco_routing import audit_routing
from .cisco_hardening import audit_cisco_hardening
from .coverage import catalog_for
from .models import Finding
from .parser import CISCO_IOS, FORTIGATE, ParsedConfig
from .redaction import mask_values, redact_config, shared_secret_values
from . import rules as v1

log = logging.getLogger("netaudit.assessment")

from . import __version__ as ENGINE_VERSION  # noqa: E402  (engine version follows the release)
OUTCOMES = ("PASS", "FAIL", "NOT_APPLICABLE", "MANUAL_REVIEW", "NOT_ASSESSED", "ERROR")

# Rule IDs per family, as implemented in each v1 module. A test checks this against the module sources.
FAMILY_RULES: dict[str, tuple[str, ...]] = {
    "cisco-core": tuple(f"CISCO-{n:03d}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 10, 15, 16, 17, 18)),
    "cisco-acl": tuple(f"CISCO-{n:03d}" for n in (9, 11, 12, 13, 14, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 82, 84)),
    "cisco-routing": ("CISCO-019", "CISCO-020", "CISCO-021", "CISCO-081"),
    "cisco-extended": tuple(f"CISCO-{n:03d}" for n in range(22, 58)),
    "cisco-management": tuple(f"CISCO-{n:03d}" for n in (26, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 83)),
    "fortigate": tuple(f"FGT-{n:03d}" for n in range(1, 21)),
    "cisco-hardening": ("CISCO-085", "CISCO-086", "CISCO-087"),
}
PLATFORM_FAMILIES = {CISCO_IOS: ("cisco-core", "cisco-acl", "cisco-routing", "cisco-extended", "cisco-management", "cisco-hardening"),
                     FORTIGATE: ("fortigate",)}


def _cisco_core(cfg: ParsedConfig) -> list[Finding]:
    return v1.audit_cisco(cfg, chain=False)


FAMILY_FUNCTIONS = {
    "cisco-core": _cisco_core, "cisco-acl": audit_cisco_acls, "cisco-routing": audit_routing,
    "cisco-extended": audit_cisco_extended, "cisco-management": audit_cisco_management,
    "cisco-hardening": audit_cisco_hardening, "fortigate": v1.audit_fortigate,
}


def _register_packs() -> None:
    """Each pack rule is its own family, so one failing check becomes one ERROR outcome and never hides the others."""
    from .packs import packs
    from .packs.base import run_pack
    for pack in packs().values():
        names = []
        for rule in pack.rules:
            fam = f"{pack.family}:{rule.id}"
            FAMILY_RULES[fam] = (rule.id,)
            names.append(fam)

            def run(cfg: ParsedConfig, _pack=pack, _rule=rule):
                ctx = cfg.metadata.get("_pack_ctx")
                if ctx is None:
                    ctx = cfg.metadata["_pack_ctx"] = _pack.context(cfg.raw)
                from .packs.base import Pack
                single = Pack(**{**_pack.__dict__, "rules": [_rule]})
                found, errors = run_pack(single, cfg.raw, ctx)
                if errors:
                    raise RuntimeError(errors[_rule.id])
                return found
            FAMILY_FUNCTIONS[fam] = run
        PLATFORM_FAMILIES[pack.vendor] = tuple(names)


def platform_rules(vendor: str) -> list[str]:
    ids: set[str] = set()
    for family in PLATFORM_FAMILIES.get(vendor, ()):
        ids.update(FAMILY_RULES[family])
    return sorted(ids)


@dataclass
class RuleRun:
    findings: list[Finding]
    errors: dict[str, str]          # family -> error reference shown to the analyst


def run_rules(cfg: ParsedConfig) -> RuleRun:
    """Run each rule family in isolation and return v1-identical findings plus family errors."""
    families = PLATFORM_FAMILIES.get(cfg.vendor)
    try:
        return _run_families(cfg, families)
    finally:
        cfg.metadata.pop("_pack_ctx", None)


def _run_families(cfg: ParsedConfig, families) -> RuleRun:
    if not families:
        return RuleRun(v1.audit_config(cfg), {})
    findings: list[Finding] = []
    errors: dict[str, str] = {}
    for family in families:
        try:
            findings.extend(FAMILY_FUNCTIONS[family](cfg))
        except Exception as exc:  # noqa: BLE001 - converted into ERROR outcomes, never into a pass
            ref = hashlib.sha256(f"{family}{exc!r}".encode()).hexdigest()[:8]
            log.exception("rule family %s failed (ref %s)", family, ref)
            errors[family] = f"{type(exc).__name__} (reference {ref})"
    # v1 dispatch adds platform notices (GEN-003) and applies central evidence redaction.
    return RuleRun(v1.audit_config(cfg, precomputed=findings), errors)


# --------------------------------------------------------------------------- rule outcomes
def rule_outcomes(cfg: ParsedConfig, reported: list[Finding], raw_findings: list[Finding], errors: dict[str, str],
                  enabled_rules: list[str] | None, all_rules: bool) -> list[dict]:
    """One explicit outcome per rule of the device's platform."""
    families = PLATFORM_FAMILIES.get(cfg.vendor, ())
    if not families:
        return []
    fired = {f.rule_id for f in reported}
    fired_raw = {f.rule_id for f in raw_findings}
    enabled = set(enabled_rules or [])
    errored = {rid for fam in errors for rid in FAMILY_RULES[fam]}
    catalog: dict[str, list[tuple]] = {}
    for control in catalog_for(cfg.vendor):
        if control[3]:
            catalog.setdefault(control[3], []).append(control)
    out = []
    for rule_id in platform_rules(cfg.vendor):
        if not all_rules and rule_id not in enabled:
            outcome, reason = "NOT_ASSESSED", "Disabled in the selected audit profile."
        elif rule_id in errored:
            fams = [f for f in errors if rule_id in FAMILY_RULES[f]]
            outcome, reason = "ERROR", "The check could not complete: " + "; ".join(errors[f] for f in fams)
        elif rule_id in fired:
            outcome, reason = "FAIL", "The check found at least one instance of its failure condition."
        elif rule_id in fired_raw:
            outcome, reason = "FAIL", "The check found its failure condition."
        else:
            outcome, reason = _derived(cfg, catalog.get(rule_id, []))
        count = sum(1 for f in reported if f.rule_id == rule_id)
        out.append({"rule_id": rule_id, "outcome": outcome, "reason": reason, "findings": count})
    return out


def _derived(cfg: ParsedConfig, controls: list[tuple]) -> tuple[str, str]:
    if not controls:
        return "NOT_ASSESSED", "The check ran without a finding, but it has no defined pass criteria yet; review manually."
    applicable = [c for c in controls if not c[5] or re.search(c[5], cfg.raw, re.I | re.M)]
    if not applicable:
        return "NOT_APPLICABLE", "The configuration feature this check covers was not found."
    kinds = {c[4] for c in applicable}
    if "implemented" in kinds:
        return "PASS", "The automated check is complete for this feature and found no failure condition."
    if kinds & {"partial", "manual"}:
        return "MANUAL_REVIEW", "Automated parsing is partial for this feature; absence of a finding is not a pass."
    return "NOT_ASSESSED", "No automated assessment exists for this feature."


def outcome_summary(results: list[dict]) -> dict[str, int]:
    counts = {o: 0 for o in OUTCOMES}
    for r in results:
        counts[r["outcome"]] += 1
    return counts


# --------------------------------------------------------------------------- evidence line numbers
_WS = re.compile(r"\s+")


def _norm(text: str) -> str:
    return _WS.sub(" ", str(text)).strip().lower()


def locate_evidence(raw: str, findings: list[Finding]) -> None:
    """Set `evidence_lines` (1-based line numbers in the uploaded file, or None for derived text)."""
    redacted = redact_config(raw)
    norm = [_norm(x) for x in redacted]
    index: dict[str, list[int]] = {}
    for i, value in enumerate(norm):
        if value:
            index.setdefault(value, []).append(i)
    top_level = [not (line[:1].isspace()) for line in redacted]
    for finding in findings:
        if finding.evidence_lines and len(finding.evidence_lines) == len(finding.evidence) and any(x for x in finding.evidence_lines):
            continue        # vendor packs record source lines themselves (Junos / PAN-OS are converted before checking)
        start, end = _section_span(finding.section, norm, top_level, index)
        lines: list[int | None] = []
        for ev in finding.evidence:
            key = _norm(ev)
            hits = index.get(key, [])
            if not hits and len(key) >= 12:
                # Rules sometimes quote only the start of a line (for example "snmp-server group X v3 auth").
                hits = [i for i, value in enumerate(norm) if value.startswith(key + " ")]
            chosen = next((h for h in hits if start is not None and start <= h <= end), None)
            if chosen is None and hits:
                chosen = hits[0]
            if chosen is None and start is not None:
                chosen = _acl_reference(key, norm, start, end)
            lines.append(chosen + 1 if chosen is not None else None)
        finding.evidence_lines = lines


_SEQ = re.compile(r"^seq (\d+)\b")


def _acl_reference(key: str, norm: list[str], start: int, end: int) -> int | None:
    """Map ACL analysis evidence to the configuration: 'ACL: NAME' to the ACL header, 'seq N ...' to entry N."""
    if key.startswith("acl: "):
        return start
    m = _SEQ.match(key)
    if m:
        prefix = m.group(1) + " "
        return next((i for i in range(start + 1, end + 1) if norm[i].startswith(prefix)), None)
    return None


def _section_span(section: str, norm: list[str], top_level: list[bool], index: dict[str, list[int]]):
    key = _norm(section)
    if not key or key in {"global", "custom check"}:
        return None, None
    hits = index.get(key)
    if not hits:
        return None, None
    start = hits[0]
    end = start
    for j in range(start + 1, len(norm)):
        if top_level[j] and norm[j] and not norm[j].startswith("!"):
            # FortiOS nesting uses indentation too; 'next'/'end' close blocks.
            break
        end = j
    return start, max(end, start)


# --------------------------------------------------------------------------- identity and priority
def asset_key(vendor: str, facts: dict, hostname: str | None, filename: str) -> str:
    identity = (facts or {}).get("serial_number") or (facts or {}).get("hostname") or hostname or filename
    return f"{vendor}:{identity}".lower()


def fingerprint(asset: str, finding: Finding) -> str:
    material = "|".join([asset, finding.rule_id, _norm(finding.section), "\n".join(_norm(e) for e in finding.evidence)])
    return "f2:" + hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:24]


SEVERITY_BASE = {"Critical": 60, "High": 45, "Medium": 25, "Low": 10, "Informational": 0}
EXPOSURE = {"internet_facing": 1.5, "management": 1.3, "internal": 1.0, "isolated": 0.6, "unknown": 1.0}
CRITICALITY = {"Critical": 1.4, "High": 1.2, "Medium": 1.0, "Low": 0.8, "Unassigned": 1.0}


def priority(severity: str, exposure: str = "unknown", criticality: str = "Unassigned", kev: bool = False,
             weights: dict | None = None, epss: float | None = None, epss_percentile: float | None = None,
             exploits: list | tuple = ()) -> tuple[int, str, list[dict]]:
    w = weights or {}
    base = w.get("severity", SEVERITY_BASE).get(severity, 0)
    exp = w.get("exposure", EXPOSURE).get(exposure or "unknown", 1.0)
    crit = w.get("criticality", CRITICALITY).get(criticality or "Unassigned", 1.0)
    from .intel import EPSS_THRESHOLD, WEAPON_NAMES, WEAPONIZED
    weapon = sorted(set(exploits or ()) & WEAPONIZED)
    likely = (epss is not None and epss >= EPSS_THRESHOLD) or bool(weapon)
    exploit = 1.5 if kev else 1.3 if likely else 1.0
    score = max(0, min(100, round(base * exp * crit * exploit)))
    band = "P1" if score >= 75 else "P2" if score >= 50 else "P3" if score >= 25 else "P4"
    factors = [{"name": "severity", "value": severity, "weight": base},
               {"name": "exposure", "value": exposure or "unknown", "weight": exp},
               {"name": "business criticality", "value": criticality or "Unassigned", "weight": crit}]
    if kev:
        factors.append({"name": "known exploited (CISA KEV)", "value": "yes", "weight": exploit})
    if epss is not None:
        pct = f", {round(epss_percentile * 100)}th percentile" if epss_percentile is not None else ""
        factors.append({"name": "exploit prediction (EPSS, 30 days)", "value": f"{epss:.3f}{pct}",
                        "weight": exploit if (epss >= EPSS_THRESHOLD) and not kev else 1.0})
    if exploits:
        factors.append({"name": "public exploit", "value": ", ".join(WEAPON_NAMES.get(x, x) for x in exploits),
                        "weight": exploit if weapon and not kev and not (epss is not None and epss >= EPSS_THRESHOLD) else 1.0})
    return score, band, factors


def mask_reused_secrets(raw: str, findings: list[Finding]) -> None:
    """Mask secret values reused outside their definition line (for example a community string used as an SNMPv3 group name)."""
    values = shared_secret_values(raw)
    if not values:
        return
    for f in findings:
        f.title = mask_values(f.title, values)
        f.description = mask_values(f.description, values)
        f.impact = mask_values(f.impact, values)
        f.recommendation = mask_values(f.recommendation, values)
        f.section = mask_values(f.section, values)
        f.evidence = [mask_values(x, values) for x in f.evidence]


_register_packs()
