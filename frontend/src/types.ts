export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
export const WORKFLOW = ['Open', 'In Progress', 'Accepted Risk', 'False Positive', 'Closed'];
export const VERIFICATION = ['Pending', 'Submitted', 'Verified', 'Rejected'];
export const COVERAGE_STATUSES = ['Pass', 'Fail', 'Manual Review', 'Not Assessed', 'Not Applicable'];

export type Finding = {
  finding_id: string; rule_id: string; title: string; severity: Severity; category: string; description: string;
  impact: string; recommendation: string; evidence: string[]; section?: string; status: string; assigned_to?: string;
  analyst_note?: string; verification_status?: string; verification_evidence?: string; compliance_refs?: Record<string, string[]>;
  evidence_lines?: (number | null)[]; fingerprint?: string; remediation?: Remediation; priority_score?: number; priority_band?: string;
  priority_factors?: { name: string; value: string; weight: number }[]; due_date?: string; suppression_id?: string; first_seen?: string;
};
export type Remediation = { summary?: string; commands?: string[]; validated?: boolean; lockout_risk?: boolean; caution?: string | null };
export type RuleResult = { rule_id: string; outcome: string; reason: string; findings: number };
export type VulnMatch = {
  match_id: string; vuln_id: string; title: string; summary: string; source: string; cves: string[]; advisory_ids: string[];
  cvss_score: number | null; cvss_vector: string; severity: string; kev: boolean; kev_added: string; published: string; references: string[];
  os_family: string; version: string; status: string; status_label: string; reason: string;
  prerequisites: { id: string; label: string; result: boolean | null; note?: string }[]; fixed_versions: string[];
  bundle_version: string; workflow_status: string; analyst_note: string; priority_score?: number; priority_band?: string;
  epss?: number | null; epss_percentile?: number | null; exploit_class?: string; exploit_class_reason?: string;
  vulncheck_kev?: boolean; exploits?: string[];
  priority_factors?: { name: string; value: string; weight: number | string }[];
};
export type CoverageControl = { control_id: string; domain: string; title: string; rule_id?: string | null; status: string; reason: string };
export type Device = {
  filename: string; vendor: string; hostname: string | null; findings: Finding[]; lines_parsed: number; risk_score: number;
  risk_level: string; device_facts?: Record<string, any>; coverage?: CoverageControl[];
  asset_key?: string; rule_results?: RuleResult[]; vulnerabilities?: VulnMatch[]; exposure?: string; criticality?: string;
};
export type Audit = {
  audit_id: string; profile_id?: string; profile_name?: string; created_at: string; files: Device[]; total_findings: number;
  severity_counts: Record<string, number>; risk_score: number; risk_level: string; compliance_summary: Record<string, number>;
  benchmark_summary?: Record<string, any>; project_id?: string; engine_version?: string;
  rule_outcomes?: Record<string, number>; errors?: string[]; intel_bundle?: { bundle_id?: string; bundle_version?: string };
  vulnerability_summary?: { matched?: number; kev?: number; critical?: number; by_status?: Record<string, number>; by_exploit_class?: Record<string, number>; epss_scored?: number;
    public_exploit?: number; attack_module?: number; vulncheck_kev?: number; lifecycle?: boolean; evaluated?: boolean;
    bundle_version?: string; bundle_created?: string; notes?: string[] };
  coverage_summary?: { total_controls: number; applicable_controls: number; assessed_controls: number; coverage_percent: number;
    counts: Record<string, number>; domains: Record<string, Record<string, number>>; disclaimer?: string };
};
export type FindingRow = Finding & { device: string; file: string; vendor: string };
export type Profile = {
  profile_id: string; name: string; description: string; is_builtin: boolean;
  config: { all_rules: boolean; enabled_rules: string[]; severity_overrides: Record<string, string>; custom_checks: any[] };
};
export type User = { username: string; display_name: string; role: string };
export const OUTCOMES = ['FAIL', 'ERROR', 'MANUAL_REVIEW', 'NOT_ASSESSED', 'NOT_APPLICABLE', 'PASS'];
export const outcomeLabel = (o: string) => ({ PASS: 'Pass', FAIL: 'Fail', NOT_APPLICABLE: 'Not applicable', MANUAL_REVIEW: 'Manual review', NOT_ASSESSED: 'Not assessed', ERROR: 'Error' } as Record<string, string>)[o] || o;

export const isOpen = (f: { status: string }) => !['Closed', 'False Positive'].includes(f.status);
export const deviceName = (d: Device) => d.hostname || d.filename;
export function rows(audit: Audit | null): FindingRow[] {
  if (!audit) return [];
  return audit.files.flatMap(d => d.findings.map(f => ({ ...f, device: deviceName(d), file: d.filename, vendor: d.vendor })));
}
export const sevRank = (s: string) => { const i = SEVERITIES.indexOf(s as Severity); return i < 0 ? 9 : i; };
export function fmtDate(iso: string) {
  const d = new Date(iso); return isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
