
from pydantic import BaseModel, Field
from typing import Literal

Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]

class Finding(BaseModel):
    finding_id: str = ""
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    impact: str
    recommendation: str
    evidence: list[str] = Field(default_factory=list)
    section: str = ""
    status: str = "Open"
    assigned_to: str = ""
    analyst_note: str = ""
    verification_status: str = "Pending"
    verification_evidence: str = ""
    compliance_refs: dict[str, list[str]] = Field(default_factory=dict)
    # 2.0
    evidence_lines: list[int | None] = Field(default_factory=list)   # 1-based line in the uploaded file; None = derived text
    fingerprint: str = ""            # cross-audit identity, independent of the backup file name
    rule_version: int = 1
    remediation: dict = Field(default_factory=dict)                 # {summary, commands, validated, caution, lockout_risk}
    priority_score: int = 0
    priority_band: str = ""
    priority_factors: list[dict] = Field(default_factory=list)
    due_date: str = ""
    suppression_id: str = ""
    first_seen: str = ""

class DeviceSummary(BaseModel):
    filename: str
    vendor: str
    hostname: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    lines_parsed: int = 0
    risk_score: int = 0
    risk_level: str = "Low"
    device_facts: dict = Field(default_factory=dict)
    coverage: list[dict] = Field(default_factory=list)
    # 2.0
    asset_key: str = ""
    rule_results: list[dict] = Field(default_factory=list)
    vulnerabilities: list[dict] = Field(default_factory=list)
    exposure: str = "unknown"
    criticality: str = "Unassigned"
    config_sha256: str = ""
    config_doc: dict = Field(default_factory=dict)
    stig_checks: dict = Field(default_factory=dict)
    cis: dict = Field(default_factory=dict)

class AuditResult(BaseModel):
    audit_id: str
    created_at: str
    files: list[DeviceSummary]
    total_findings: int
    severity_counts: dict[str, int]
    risk_score: int = 0
    risk_level: str = "Low"
    compliance_summary: dict[str, int] = Field(default_factory=dict)
    benchmark_summary: dict[str, dict] = Field(default_factory=dict)
    coverage_summary: dict = Field(default_factory=dict)
    profile_id: str = "default"
    profile_name: str = "Default"
    # 2.0
    project_id: str = "default"
    engine_version: str = ""
    rule_outcomes: dict[str, int] = Field(default_factory=dict)
    vulnerability_summary: dict = Field(default_factory=dict)
    intel_bundle: dict = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
