import csv, io, html
from .models import AuditResult

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def safe_cell(value):
    """Neutralise spreadsheet formula injection (CSV/XLSX).

    Any text cell that a spreadsheet could interpret as a formula is prefixed
    with an apostrophe so Excel/LibreOffice/Sheets render it as literal text.
    """
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _row(values):
    return [safe_cell(v) for v in values]

def _refs_text(f):
    return " | ".join(f"{k}: {', '.join(v)}" for k, v in f.compliance_refs.items() if v)

def to_csv(result: AuditResult) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Finding ID", "Audit Profile", "File", "Vendor", "Hostname", "Rule ID", "Finding", "Severity", "Category",
                     "Description", "Impact", "Recommendation", "Evidence", "Compliance References", "Status", "Assigned To", "Analyst Note", "Verification Status", "Verification Evidence",
                     "Evidence Lines", "Priority", "Priority Score", "Fingerprint", "First Seen", "Due Date", "Suggested Commands (not validated)"])
    for device in result.files:
        for f in device.findings:
            writer.writerow(_row([f.finding_id, f"{result.profile_name} ({result.profile_id})", device.filename, device.vendor, device.hostname or "", f.rule_id, f.title,
                             f.severity, f.category, f.description, f.impact, f.recommendation,
                             " | ".join(f.evidence), _refs_text(f), f.status, f.assigned_to, f.analyst_note, f.verification_status, f.verification_evidence,
                             " ".join(str(n) for n in f.evidence_lines if n), f.priority_band, f.priority_score, f.fingerprint, f.first_seen, f.due_date,
                             " | ".join((f.remediation or {}).get("commands", []))]))
    return buf.getvalue()

def to_html(result: AuditResult) -> str:
    """Self-contained, offline HTML report (see report_html)."""
    from .report_html import to_html as render
    return render(result)


def to_xlsx(result: AuditResult) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    wb = Workbook()
    ws = wb.active
    ws.title = "Findings"
    ws.append(["Finding ID", "File", "Vendor", "Hostname", "Rule ID", "Finding", "Severity", "Category",
               "Description", "Impact", "Recommendation", "Evidence", "Compliance References", "Status", "Assigned To", "Analyst Note", "Verification Status", "Verification Evidence",
               "Evidence Lines", "Priority", "Fingerprint", "First Seen", "Due Date", "Suggested Commands (not validated)"])
    for device in result.files:
        for f in device.findings:
            ws.append(_row([f.finding_id, device.filename, device.vendor, device.hostname or "", f.rule_id, f.title,
                       f.severity, f.category, f.description, f.impact, f.recommendation,
                       "\n".join(f.evidence), _refs_text(f), f.status, f.assigned_to, f.analyst_note, f.verification_status, f.verification_evidence,
                       " ".join(str(n) for n in f.evidence_lines if n), f"{f.priority_band} ({f.priority_score})" if f.priority_band else "",
                       f.fingerprint, f.first_seen, f.due_date, "\n".join((f.remediation or {}).get("commands", []))]))
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="17365D")
        cell.alignment = Alignment(wrap_text=True, vertical="top")
    widths = [16,28,24,22,14,34,12,22,55,45,55,50,55,16,20,40,22,50,14,12,26,22,12,50]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
    def sheet(title, header, rows, widths):
        ws2 = wb.create_sheet(title)
        ws2.append(header)
        for r in rows:
            ws2.append(_row(r))
        for cell in ws2[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="17365D")
        for i, w in enumerate(widths, 1):
            ws2.column_dimensions[get_column_letter(i)].width = w
        ws2.freeze_panes = "A2"
        ws2.auto_filter.ref = ws2.dimensions
        for row in ws2.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
    sheet("Vulnerabilities", ["Match ID", "Device", "Version", "Advisory", "CVEs", "Title", "Status", "Basis", "CVSS", "Known exploited",
                              "VulnCheck KEV", "Public exploits", "EPSS", "EPSS percentile", "Exploit class", "Fixed in", "Priority", "Workflow", "Analyst note", "Bundle"],
          [[v["match_id"], d.hostname or d.filename, v["version"], v["vuln_id"], ", ".join(v.get("cves", [])), v["title"], v["status_label"],
            v["reason"], v.get("cvss_score"), "Yes" if v.get("kev") else "No", "Yes" if v.get("vulncheck_kev") else "No",
            ", ".join(v.get("exploits") or []), v.get("epss"), v.get("epss_percentile"), v.get("exploit_class", ""),
            ", ".join(v.get("fixed_versions", [])),
            v.get("priority_band", ""), v.get("workflow_status", "Open"), v.get("analyst_note", ""), v.get("bundle_version", "")]
           for d in result.files for v in d.vulnerabilities],
          [16, 22, 12, 26, 24, 50, 22, 50, 8, 10, 10, 20, 8, 10, 12, 24, 10, 14, 30, 16])
    sheet("Rule Results", ["Device", "Rule ID", "Outcome", "Findings", "Reason"],
          [[d.hostname or d.filename, r["rule_id"], r["outcome"], r["findings"], r["reason"]] for d in result.files for r in d.rule_results],
          [24, 12, 16, 10, 80])
    from .report_model import CIS_STATUS, DOC_TABLES, cis_devices
    cis_rows = [[d.hostname or d.filename, d.cis["name"], d.cis["version"], r["id"], f"Level {r['level']}", r["assessment"], r.get("title", ""),
                 CIS_STATUS.get(r["status"], r["status"]), r["reason"], " | ".join(r["evidence"])] for d in cis_devices(result) for r in d.cis["results"]]
    if cis_rows:
        sheet("CIS Benchmark", ["Device", "Benchmark", "Version", "Recommendation", "Level", "CIS assessment", "Title", "Result", "Reason", "Evidence"],
              cis_rows, [22, 34, 9, 14, 9, 13, 50, 14, 60, 50])
    for key, label, cols in DOC_TABLES:
        rows = [[d.hostname or d.filename] + [r.get(k, "") for k, _ in cols] for d in result.files for r in (d.config_doc or {}).get(key, [])]
        if rows:
            sheet(f"Config - {label}"[:31], ["Device"] + [h for _, h in cols], rows, [22] + [22] * len(cols))
    summary = wb.create_sheet("Audit Summary")
    summary.append(["Metric", "Value"])
    summary.append(["Audit ID", result.audit_id])
    summary.append(_row(["Audit Profile", f"{result.profile_name} ({result.profile_id})"]))
    summary.append(["Created (UTC)", result.created_at])
    summary.append(["Configuration files", len(result.files)])
    summary.append(["Total findings", result.total_findings])
    summary.append(["Risk score (0-100)", result.risk_score])
    summary.append(["Risk level", result.risk_level])
    for severity, count in result.severity_counts.items():
        summary.append([f"{severity} findings", count])
    for framework, count in result.compliance_summary.items():
        summary.append([f"{framework} mapped findings", count])
    for cell in summary[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="17365D")
    summary.column_dimensions["A"].width = 42
    summary.column_dimensions["B"].width = 60

    coverage_ws = wb.create_sheet("Control Coverage")
    coverage_ws.append(["Device", "Control ID", "Domain", "Control", "Assessment Status", "Reason"])
    for device in result.files:
        for control in device.coverage:
            coverage_ws.append(_row([device.hostname or device.filename, control.get("control_id",""),
                                control.get("domain",""), control.get("title",""),
                                control.get("status","Not Assessed"), control.get("reason","")]))
    for cell in coverage_ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="17365D")
    for col, width in {"A":32,"B":18,"C":24,"D":54,"E":22,"F":75}.items():
        coverage_ws.column_dimensions[col].width = width
    coverage_ws.freeze_panes = "A2"
    coverage_ws.auto_filter.ref = coverage_ws.dimensions
    for row in coverage_ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()

def to_pdf(result: AuditResult) -> bytes:
    """A4 PDF report (see report_pdf)."""
    from .report_pdf import to_pdf as render
    return render(result)
