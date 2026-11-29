"""Version-agnostic framework cross-reference hints for NetAudit Pro.

These are control-domain alignments, not certification or a claim that a
specific benchmark requirement has been fully tested.
"""
from __future__ import annotations
from .models import Finding

# NIST CSF 2.0 category IDs; ISO/IEC 27001:2022 Annex A controls;
# CIS Controls v8 safeguards where the relationship is reasonably direct.
COMMON = {
    "CISCO-001": (["PR.AA-05", "PR.PS-01"], ["A.8.20", "A.8.21"], ["4.2", "12.2"]),
    "CISCO-002": (["PR.AA-05", "PR.PS-01"], ["A.8.20", "A.8.5"], ["4.2", "12.2"]),
    "CISCO-003": (["PR.AA-05", "PR.DS-02"], ["A.8.5", "A.8.20"], ["4.2", "12.2"]),
    "CISCO-004": (["PR.DS-01", "PR.AA-05"], ["A.5.17", "A.8.5"], ["5.2", "4.2"]),
    "CISCO-005": (["PR.AA-01"], ["A.5.15"], ["6.2"]),
    "CISCO-006": (["DE.CM-01", "DE.AE-03"], ["A.8.15", "A.8.16"], ["8.2", "13.1"]),
    "CISCO-007": (["PR.PS-01", "DE.CM-01"], ["A.8.17"], ["8.4"]),
    "CISCO-008": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-009": (["PR.IR-01", "PR.AA-05"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "CISCO-010": (["PR.AA-05"], ["A.5.15", "A.8.20"], ["4.2", "6.2"]),
    "CISCO-011": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "CISCO-012": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "CISCO-013": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "CISCO-014": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "CISCO-015": (["PR.AA-01", "PR.AA-05"], ["A.5.15", "A.5.16"], ["5.2", "6.2"]),
    "CISCO-016": (["PR.AA-01", "PR.AA-05"], ["A.5.16", "A.8.5"], ["5.2", "6.2"]),
    "CISCO-017": (["PR.AA-05"], ["A.5.17", "A.8.5"], ["5.2"]),
    "CISCO-018": (["PR.AA-05"], ["A.5.17", "A.8.5"], ["5.2"]),
    "CISCO-019": (["PR.IR-01"], ["A.8.20", "A.8.21"], ["12.2"]),
    "CISCO-020": (["PR.IR-01"], ["A.8.20", "A.8.21"], ["12.2"]),
    "CISCO-021": (["PR.IR-01"], ["A.8.20", "A.8.21"], ["12.2"]),
    "FGT-001": (["PR.AA-05", "PR.PS-01"], ["A.8.20", "A.8.5"], ["4.2", "12.2"]),
    "FGT-002": (["PR.AA-05", "PR.DS-02"], ["A.8.5", "A.8.20"], ["4.2", "12.2"]),
    "FGT-003": (["PR.IR-01", "PR.AA-05"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "FGT-004": (["DE.CM-01", "DE.AE-03"], ["A.8.15", "A.8.16"], ["8.2", "13.1"]),
    "FGT-005": (["PR.PS-01", "DE.CM-01"], ["A.8.17"], ["8.4"]),
    "FGT-006": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "FGT-007": (["DE.CM-01", "DE.AE-03"], ["A.8.15", "A.8.16"], ["8.2", "13.1"]),
    "FGT-008": (["PR.IR-01", "PR.AA-05"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "FGT-009": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "FGT-010": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "FGT-011": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "FGT-014": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "FGT-017": (["PR.AA-01"], ["A.5.17"], ["5.2"]),
    "FGT-018": (["PR.AA-05"], ["A.5.10"], ["4.1"]),
    "FGT-019": (["PR.AA-03"], ["A.8.5"], ["4.10"]),
    "CISCO-085": (["DE.CM-03", "PR.PS-04"], ["A.8.15", "A.8.9"], ["8.2", "4.1"]),
    "CISCO-086": (["PR.PS-01"], ["A.8.9"], ["4.1"]),
    "CISCO-087": (["PR.AA-01", "PR.AA-03"], ["A.5.17", "A.8.5"], ["4.7", "5.2"]),
    "FGT-015": (["PR.IR-01"], ["A.8.20"], ["4.2", "12.2"]),
    "FGT-020": (["PR.IR-01"], ["A.8.20"], ["4.2", "12.2"]),
    "GEN-004": (["ID.AM-08", "PR.PS-02"], ["A.8.8"], ["2.2", "7.4"]),
    "GEN-005": (["ID.AM-08", "PR.PS-02"], ["A.8.8"], ["2.2"]),
    "FGT-016": (["PR.IR-01", "PR.DS-02"], ["A.8.20", "A.8.21"], ["4.2", "4.8", "12.2"]),
    "FGT-012": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
    "FGT-013": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2", "12.2"]),
}


# Additional NetAudit-authored control-domain crosswalks. These remain
# indicative mappings, not official benchmark implementation statements.
COMMON.update({
    "CISCO-022": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "CISCO-023": (["PR.PS-01"], ["A.8.9", "A.8.20"], ["4.2"]),
    "CISCO-024": (["PR.PS-01"], ["A.8.9", "A.8.20"], ["4.2"]),
    "CISCO-025": (["PR.AA-05", "PR.PS-01"], ["A.8.20", "A.8.5"], ["4.2", "12.2"]),
    "CISCO-026": (["PR.AA-05"], ["A.8.5", "A.8.20"], ["6.2"]),
    "CISCO-027": (["PR.AA-05"], ["A.8.20", "A.8.5"], ["4.2"]),
    "CISCO-028": (["PR.AA-05"], ["A.5.15", "A.8.5"], ["6.2"]),
    "CISCO-029": (["PR.AA-05"], ["A.5.15", "A.8.5"], ["6.2"]),
    "CISCO-030": (["PR.AA-05"], ["A.5.16", "A.8.5"], ["5.2", "6.2"]),
    "CISCO-031": (["PR.AA-05", "PR.DS-01"], ["A.5.17", "A.8.5"], ["5.2"]),
    "CISCO-032": (["PR.AA-05", "PR.DS-01"], ["A.5.17", "A.8.5"], ["5.2"]),
    "CISCO-033": (["PR.AA-05"], ["A.8.5", "A.8.20"], ["4.2", "12.2"]),
    "CISCO-034": (["PR.AA-05"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "CISCO-035": (["PR.AA-05", "PR.DS-02"], ["A.8.5", "A.8.20"], ["4.2", "12.2"]),
    "CISCO-036": (["PR.AA-05"], ["A.8.20", "A.8.22"], ["4.2", "12.2"]),
    "CISCO-037": (["PR.PS-01", "DE.CM-01"], ["A.8.17"], ["8.4"]),
    "CISCO-038": (["PR.IR-01"], ["A.8.20"], ["12.2"]),
    "CISCO-039": (["DE.CM-01", "DE.AE-03"], ["A.8.15", "A.8.16"], ["8.2"]),
    "CISCO-040": (["DE.CM-01"], ["A.8.15"], ["8.2"]),
    "CISCO-041": (["DE.CM-01", "DE.AE-03"], ["A.8.15", "A.8.16"], ["8.2", "13.1"]),
    "CISCO-042": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-043": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-044": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-045": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-046": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-047": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-048": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-049": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-050": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-051": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-052": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["12.2"]),
    "CISCO-053": (["PR.AA-05"], ["A.8.5", "A.8.20"], ["6.2"]),
    "CISCO-054": (["PR.AA-05"], ["A.5.15", "A.8.5"], ["5.2", "6.2"]),
    "CISCO-055": (["PR.AA-05", "PR.PS-01"], ["A.8.20", "A.8.21"], ["4.2", "12.2"]),
    "CISCO-056": (["PR.AA-05"], ["A.5.15", "A.8.5"], ["5.2", "6.2"]),
    "CISCO-057": (["PR.AA-05", "PR.DS-02"], ["A.8.5", "A.8.20"], ["4.2", "12.2"]),
})

# v1.6.1 rules: ACL analysis engine, management plane, credentials and hygiene.
_FILTER = (["PR.IR-01", "PR.AA-05"], ["A.8.20", "A.8.22"], ["13.4", "4.2"])
COMMON.update({
    "CISCO-058": _FILTER, "CISCO-059": _FILTER, "CISCO-060": _FILTER, "CISCO-061": _FILTER,
    "CISCO-062": _FILTER, "CISCO-063": (["PR.IR-01", "PR.DS-02"], ["A.8.20", "A.8.21"], ["13.4", "3.10"]),
    "CISCO-064": _FILTER, "CISCO-084": (["PR.PS-01", "PR.IR-01"], ["A.8.20", "A.8.22"], ["4.8", "13.4"]),
    "CISCO-065": (["DE.CM-01", "DE.AE-03"], ["A.8.15", "A.8.20"], ["8.2", "13.6"]),
    "CISCO-066": (["DE.CM-01"], ["A.8.15", "A.8.20"], ["8.2"]),
    "CISCO-067": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2"]),
    "CISCO-068": (["PR.AA-05"], ["A.8.5", "A.8.20"], ["4.2", "12.3"]),
    "CISCO-069": (["PR.IR-01"], ["A.8.20", "A.8.22"], ["13.4"]),
    "CISCO-070": (["PR.PS-01"], ["A.8.20"], ["4.2"]),
    "CISCO-071": (["PR.AA-05"], ["A.8.20", "A.8.5"], ["4.2"]),
    "CISCO-072": (["PR.AA-01", "PR.AA-03"], ["A.5.17", "A.8.5"], ["5.2"]),
    "CISCO-073": (["PR.AA-01"], ["A.5.17", "A.8.5"], ["5.2"]),
    "CISCO-074": (["PR.AA-01", "PR.DS-02"], ["A.5.17", "A.8.24"], ["5.2"]),
    "CISCO-075": (["PR.DS-01", "PR.AA-01"], ["A.8.24", "A.5.17"], ["3.11"]),
    "CISCO-076": (["PR.AA-05"], ["A.8.5", "A.8.20"], ["4.2"]),
    "CISCO-077": (["PR.AA-05"], ["A.8.5", "A.8.20"], ["4.2"]),
    "CISCO-078": (["PR.AA-01", "PR.AA-05"], ["A.5.17", "A.8.5"], ["4.7", "5.2"]),
    "CISCO-079": (["PR.AA-01"], ["A.5.15"], ["6.2"]),
    "CISCO-080": (["PR.PS-01"], ["A.8.9", "A.8.20"], ["4.8"]),
    "CISCO-081": (["PR.IR-01"], ["A.8.9", "A.8.20"], ["4.2"]),
    "CISCO-082": (["PR.PS-01", "PR.IR-01"], ["A.8.9"], ["4.2"]),
    "CISCO-083": (["PR.PS-01"], ["A.8.9"], ["4.2"]),
})

def attach_compliance_refs(findings: list[Finding]) -> list[Finding]:
    result = []
    for finding in findings:
        nist, iso, cis = COMMON.get(finding.rule_id, ([], [], []))
        refs = {
            "NIST CSF 2.0": nist,
            "ISO/IEC 27001:2022 Annex A": iso,
            "CIS Controls v8": [f"Safeguard {x}" for x in cis],
        }
        result.append(finding.model_copy(update={"compliance_refs": refs}))
    return result

# v1.6.1 scoring: each open finding removes a fixed share of the *remaining* posture, so the score
# rises with every finding but never saturates at 100 after a handful of High findings. The band is
# taken from the highest open severity, so a device without Critical findings is never "Critical".
FACTORS = {"Critical": 0.40, "High": 0.20, "Medium": 0.07, "Low": 0.02, "Informational": 0.0}
WEIGHTS = {k: round(v * 100) for k, v in FACTORS.items()}  # retained for display/back-compatibility
BANDS = {"Critical": "Critical", "High": "High", "Medium": "Moderate", "Low": "Low", "Informational": "Low"}

# Workflow states that remove a finding from the residual-risk score. "Accepted Risk" is
# deliberately still counted: accepting a risk does not remove it.
NON_SCORING_STATUSES = {"closed", "false positive"}


def score_findings(findings: list[Finding]) -> tuple[int, str]:
    """Risk score 0-100 = 100 x (1 - product(1 - factor)) over open findings; band = highest open severity."""
    open_findings = [f for f in findings if f.status.lower() not in NON_SCORING_STATUSES]
    remaining = 1.0
    for f in open_findings:
        remaining *= 1 - FACTORS.get(f.severity, 0.0)
    score = round(100 * (1 - remaining))
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    top = next((s for s in order if any(f.severity == s for f in open_findings)), None)
    return score, BANDS.get(top, "Low") if top else "Low"

def compliance_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"NIST CSF 2.0": 0, "ISO/IEC 27001:2022 Annex A": 0, "CIS Controls v8": 0}
    for finding in findings:
        for framework, refs in finding.compliance_refs.items():
            if refs:
                counts[framework] = counts.get(framework, 0) + 1
    return counts
