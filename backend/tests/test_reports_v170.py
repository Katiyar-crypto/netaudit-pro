"""v1.7.0 report templates: self-contained HTML, safe escaping, paging and consistent ordering."""
import io
import re
from pathlib import Path

import pytest

from app.models import AuditResult, DeviceSummary, Finding
from app.findings import assign_finding_ids
from app import report_model
from app.reporting import to_html, to_pdf

FIXTURE = Path(__file__).parent / "fixtures" / "lab_edge_iosxe176.txt"


def _audit(findings, audit_id="rep-170"):
    device = assign_finding_ids(DeviceSummary(filename="edge.cfg", vendor="Cisco IOS", hostname="EDGE-1", findings=findings))
    counts = {s: 0 for s in report_model.SEVERITIES}
    for f in device.findings:
        counts[f.severity] += 1
    return AuditResult(audit_id=audit_id, created_at="2026-11-24T10:00:00Z", files=[device],
                       total_findings=len(device.findings), severity_counts=counts, risk_score=60, risk_level="High")


def _f(rule, sev, title="Telnet allowed", category="Management Access", status="Open", evidence=None, section="line vty 0 4"):
    return Finding(rule_id=rule, title=title, severity=sev, category=category, description="d", impact="i",
                   recommendation="r", evidence=evidence or ["transport input telnet"], section=section, status=status)


def test_html_report_is_self_contained_and_offline():
    html = to_html(_audit([_f("CISCO-001", "High")]))
    assert html.lstrip().lower().startswith("<!doctype html>")
    # No external fonts, scripts, stylesheets or images: the report must open on an air-gapped analyst machine.
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html, re.I)
    assert "@import" not in html and "fonts.googleapis" not in html


def test_html_report_escapes_configuration_content():
    hostile = ['description <script>alert(1)</script>', 'banner motd ^C<img src=x onerror=alert(2)>^C']
    html = to_html(_audit([_f("CISCO-001", "High", title="<b>x</b>", evidence=hostile)]))
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_html_report_lists_every_finding_id_and_core_sections():
    audit = _audit([_f("CISCO-001", "High"), _f("CISCO-003", "Medium", title="SNMP communities", category="SNMP", section="global"),
                    _f("CISCO-007", "Low", title="NTP", category="Time Synchronization", section="global", status="Closed")])
    html = to_html(audit)
    for f in audit.files[0].findings:
        assert f.finding_id in html
    for anchor in ('id="summary"', 'id="findings"', 'id="coverage"'):
        assert anchor in html
    assert "Print or save as PDF" in html


def test_report_model_orders_by_severity_and_counts_only_open_findings():
    audit = _audit([_f("CISCO-007", "Low", title="NTP", section="global"), _f("CISCO-001", "High"),
                    _f("CISCO-002", "Critical", title="Plain secret", section="global", status="False Positive"),
                    _f("CISCO-001", "High", section="line vty 5 15")])
    model = report_model.build(audit)
    severities = [f.severity for _, f in model["pairs"]]
    assert severities == sorted(severities, key=report_model.SEVERITY_RANK.get)
    assert model["open_counts"].get("Critical", 0) == 0
    assert model["open_counts"]["High"] == 2
    # Most significant issues show one entry per rule, never the same rule twice.
    top_rules = [f.rule_id for _, f in model["top"]]
    assert len(top_rules) == len(set(top_rules))
    assert top_rules[0] == "CISCO-001"


def test_narrative_keeps_finding_titles_verbatim():
    model = report_model.build(_audit([_f("CISCO-001", "High", title="SNMP community strings configured", category="SNMP")]))
    text = " ".join(model["narrative"])
    assert "SNMP community strings configured" in text
    assert "1 high severity issue remains open" in text


def test_pdf_report_has_page_numbers_and_findings_index():
    pypdf = pytest.importorskip("pypdf")
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    audit = client.post("/api/audits", files=[("files", (FIXTURE.name, FIXTURE.read_bytes()))]).json()
    body = client.get(f"/api/audits/{audit['audit_id']}/pdf").content
    reader = pypdf.PdfReader(io.BytesIO(body))
    text = [p.extract_text() or "" for p in reader.pages]
    n = len(reader.pages)
    assert n > 5
    # The cover carries no page furniture; every following page is numbered against the true total.
    assert f"Page 2 of {n}" in text[1] and f"Page {n} of {n}" in text[-1]
    joined = "\n".join(text)
    for f in audit["files"][0]["findings"]:
        assert f["finding_id"] in joined


def test_direct_pdf_render_handles_empty_audit():
    audit = AuditResult(audit_id="empty", created_at="2026-11-24T10:00:00Z",
                        files=[DeviceSummary(filename="x.cfg", vendor="Cisco IOS", findings=[])],
                        total_findings=0, severity_counts={})
    pdf = to_pdf(audit)
    assert pdf[:5] == b"%PDF-"
    html = to_html(audit)
    assert "No open findings" in html
    assert "no scored issues remain open" in html
