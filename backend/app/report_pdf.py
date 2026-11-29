"""A4 PDF assessment report (reportlab). Mirrors the HTML report structure via report_model."""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from .models import AuditResult
from .report_model import (COVERAGE_COLOURS, COVERAGE_STATUSES, SEVERITIES, SEVERITY_COLOURS, build, device_name,
                           CIS_COLOURS, CIS_STATUS, DOC_TABLES, cis_attribution, cis_devices, evidence_with_lines, human_date, rule_limits,
                           vulnerabilities)

PDF_EVIDENCE_LINES = 30


def to_pdf(result: AuditResult) -> bytes:
    from reportlab.graphics.shapes import Drawing, Rect
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas as rl_canvas
    from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                    Table, TableStyle)

    m = build(result)
    ink, ink2, muted = colors.HexColor("#18212c"), colors.HexColor("#46515e"), colors.HexColor("#6c7682")
    rule, wash, accent = colors.HexColor("#d9dee5"), colors.HexColor("#f3f5f8"), colors.HexColor("#2456c4")
    sev = {k: colors.HexColor(v) for k, v in SEVERITY_COLOURS.items()}
    width = A4[0] - 34 * mm

    base = getSampleStyleSheet()["BodyText"]
    S = lambda name, **kw: ParagraphStyle(name, parent=base, **{"textColor": ink, **kw})
    st = {
        "kicker": S("kicker", fontSize=10, leading=14, textColor=ink2),
        "title": S("title", fontName="Helvetica-Bold", fontSize=30, leading=34),
        "scope": S("scope", fontSize=12, leading=16, textColor=ink2),
        "band": S("band", fontName="Helvetica-Bold", fontSize=40, leading=44),
        "score": S("score", fontName="Helvetica-Bold", fontSize=16, leading=20),
        "h1": S("h1", fontName="Helvetica-Bold", fontSize=18, leading=22, spaceBefore=4, spaceAfter=8),
        "h2": S("h2", fontName="Helvetica-Bold", fontSize=12.5, leading=16, spaceBefore=10, spaceAfter=4),
        "body": S("body", fontSize=9.5, leading=14, spaceAfter=6),
        "lead": S("lead", fontSize=10.5, leading=15.5, spaceAfter=7),
        "small": S("small", fontSize=7.8, leading=10.5, textColor=ink2),
        "cell": S("cell", fontSize=8.3, leading=11),
        "cellb": S("cellb", fontName="Helvetica-Bold", fontSize=8.3, leading=11),
        "th": S("th", fontName="Helvetica-Bold", fontSize=8, leading=10.5, textColor=ink2),
        "kpi": S("kpi", fontName="Helvetica-Bold", fontSize=20, leading=23),
        "mono": S("mono", fontName="Courier", fontSize=7.6, leading=10, textColor=ink),
        "ftitle": S("ftitle", fontName="Helvetica-Bold", fontSize=11.5, leading=14.5),
        "label": S("label", fontName="Helvetica-Bold", fontSize=8, leading=10.5, textColor=ink2),
    }
    P = lambda text, style="body": Paragraph(text, st[style])

    def sev_label(s: str) -> str:
        return f'<font color="{SEVERITY_COLOURS.get(s, "#777")}">&#9632;</font> <b>{escape(s)}</b>'

    def table(rows, widths, header=True, zebra=False, extra=None):
        t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                 ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("LINEBELOW", (0, 1), (-1, -1), 0.4, rule)]
        if header:
            style += [("LINEBELOW", (0, 0), (-1, 0), 1.2, ink)]
        t.setStyle(TableStyle(style + (extra or [])))
        return t

    def strip(pairs, h=16):
        d = Drawing(width, h)
        n = max(len(pairs), 1)
        gap = 1.2 if n < 120 else 0.4
        w = (width - gap * (n - 1)) / n
        for i, (_, f) in enumerate(pairs):
            d.add(Rect(i * (w + gap), 0, max(w, 0.6), h, fillColor=sev.get(f.severity, muted), strokeColor=None))
        return d

    story = []
    # ---------------------------------------------------------------- cover
    devices = sorted({device_name(d) for d in result.files})
    oc = m["open_counts"]
    legend = "&nbsp;&nbsp;&nbsp;".join(f"{sev_label(s)} {oc[s]}" for s in SEVERITIES)
    facts = table([[P("Assessment ID", "small"), P("Generated", "small"), P("Audit profile", "small"), P("Devices", "small")],
                   [P(escape(result.audit_id), "cell"), P(escape(m["generated"]), "cell"), P(escape(result.profile_name), "cell"),
                    P(str(len(result.files)), "cell")]], [width * .34, width * .26, width * .26, width * .14], header=False,
                  extra=[("LINEBELOW", (0, 0), (-1, -1), 0, colors.white)])
    story += [Spacer(1, 38 * mm), P("NetAudit Pro offline configuration assessment", "kicker"), Spacer(1, 8 * mm),
              P("Network configuration<br/>security assessment", "title"), Spacer(1, 4 * mm),
              P(escape(", ".join(devices[:4]) + (f" and {len(devices) - 4} more" if len(devices) > 4 else "")), "scope"),
              Spacer(1, 16 * mm),
              table([[P(escape(result.risk_level), "band"), P(f"{result.risk_score} <font size=10 color='#6c7682'>of 100 risk score</font>", "score")],
                     [P("Overall risk rating", "small"), ""]], [width * .42, width * .58], header=False,
                    extra=[("LINEBELOW", (0, 0), (-1, -1), 0, colors.white), ("VALIGN", (0, 0), (-1, 0), "BOTTOM")]),
              Spacer(1, 6 * mm), strip(m["open_pairs"]), Spacer(1, 3 * mm), P(legend, "small"),
              P("Each mark is one open finding, most severe first.", "small"), Spacer(1, 12 * mm), facts,
              Spacer(1, 30 * mm), P("Confidential. Contains configuration evidence; credentials are redacted.", "small"), PageBreak()]

    # ---------------------------------------------------------------- executive summary
    story += [P("Executive summary", "h1")] + [P(escape(x), "lead") for x in m["narrative"]]
    covp = float(m["coverage"].get("coverage_percent", 0))
    kpis = [(len(m["open_pairs"]), "open findings"), (oc["Critical"] + oc["High"], "critical or high"),
            (f"{covp:.0f}%", "of applicable controls checked automatically"), (m["closed"], "closed or false positive")]
    story += [Spacer(1, 2 * mm), table([[P(str(v), "kpi") for v, _ in kpis], [P(escape(t), "small") for _, t in kpis]],
                                       [width / 4] * 4, header=False,
                                       extra=[("LINEABOVE", (0, 0), (-1, 0), 0.6, rule), ("LINEBELOW", (0, 1), (-1, 1), 0.6, rule),
                                              ("LINEBELOW", (0, 0), (-1, 0), 0, colors.white)])]
    if m["top"]:
        rows = [[P("Severity", "th"), P("Issue and impact", "th"), P("Device", "th"), P("Section", "th")]]
        rows += [[P(sev_label(f.severity), "cell"), P(f"<b>{escape(f.title)}</b><br/><font size=7.5 color='#46515e'>{escape(f.impact)}</font>", "cell"),
                  P(escape(device_name(d)), "cell"), P(escape(f.section or "global"), "mono")] for d, f in m["top"]]
        story += [P("Most significant issues", "h2"), table(rows, [width * .14, width * .5, width * .16, width * .2])]

    # ---------------------------------------------------------------- domains and devices
    rows = [[P("Domain", "th")] + [P("Info" if s == "Informational" else s, "th") for s in SEVERITIES] + [P("Total", "th")]]
    for dom, c in m["domains"]:
        rows.append([P(escape(dom), "cell")] + [P(str(c[s]) if c[s] else "–", "cell") for s in SEVERITIES] + [P(f"<b>{sum(c.values())}</b>", "cell")])
    rows.append([P("<b>Total</b>", "cell")] + [P(f"<b>{m['counts'][s]}</b>", "cell") for s in SEVERITIES] + [P(f"<b>{len(m['pairs'])}</b>", "cell")])
    story += [CondPageBreak(60 * mm), P("Findings by security domain", "h1"),
              P("Where the weaknesses concentrate. Counts include every finding, open or closed.", "body"),
              table(rows, [width * .28] + [width * .12] * 5 + [width * .12],
                    extra=[("ALIGN", (1, 0), (-1, -1), "RIGHT"), ("LINEABOVE", (0, -1), (-1, -1), 1.2, ink)])]

    rows = [[P("Device", "th"), P("Platform", "th"), P("Serial", "th"), P("Findings", "th"), P("Risk", "th")]]
    for d in result.files:
        facts_ = d.device_facts or {}
        by = " ".join(f"{sev_label(s)} {sum(1 for f in d.findings if f.severity == s)}" for s in SEVERITIES[:4] if any(f.severity == s for f in d.findings))
        rows.append([P(f"<b>{escape(device_name(d))}</b><br/><font size=7 color='#6c7682'>{escape(d.filename)}</font>", "cell"),
                     P(f"{escape(facts_.get('os_name') or d.vendor)} {escape(facts_.get('os_build') or facts_.get('os_version') or '')}<br/>"
                       f"<font size=7 color='#6c7682'>{escape(facts_.get('model') or 'Model not identified')}</font>", "cell"),
                     P(escape(facts_.get("serial_number") or "Not identified"), "cell"), P(by or "None", "cell"),
                     P(f"<b>{d.risk_score}</b> {escape(d.risk_level)}", "cell")])
    story += [CondPageBreak(50 * mm), P("Devices in scope", "h1"), table(rows, [width * .24, width * .22, width * .17, width * .24, width * .13])]

    # ---------------------------------------------------------------- detailed findings
    vrows = vulnerabilities(result)
    vs = result.vulnerability_summary or {}
    story += [CondPageBreak(50 * mm), P("Software vulnerabilities", "h1")]
    if vrows:
        story += [P(f"Advisories whose affected versions include the version found in each configuration (intelligence bundle "
                    f"{escape(vs.get('bundle_version') or '')}). <b>Affected</b>: version and all listed prerequisites match. "
                    f"<b>Version affected, feature use not verified</b>: confirm the advisory prerequisites. Matched {vs.get('matched', 0)}, "
                    f"known exploited {vs.get('kev', 0)}.", "body")]
        rows = [[P(h, "th") for h in ("Status", "Advisory", "Title", "CVSS", "Device", "Fixed in")]]
        rows += [[P(escape(v["status_label"]) + ("<br/><font color='#b3261e'>Known exploited</font>" if v.get("kev") else "")
                   + (f"<br/>Exploit class {escape(v['exploit_class'])}" + (f", EPSS {v['epss']:.3f}" if v.get("epss") is not None else "")
                      + (f", exploits: {escape(', '.join(v['exploits']))}" if v.get("exploits") else "") if v.get("exploit_class") else ""), "small"),
                  P(escape(v["vuln_id"]), "small"), P(escape(v["title"][:200]), "small"),
                  P(escape(str(v.get("cvss_score") if v.get("cvss_score") is not None else "–")), "small"),
                  P(escape(device_name(d)) + "<br/>" + escape(v["version"]), "small"), P(escape(", ".join(v.get("fixed_versions", [])[:3]) or "–"), "small")]
                 for d, v in vrows[:300]]
        story += [table(rows, [width * .17, width * .2, width * .3, width * .07, width * .14, width * .12])]
    else:
        story += [P("No advisory in the active intelligence bundle lists the versions found." if vs.get("evaluated")
                    else "Not evaluated: no vulnerability intelligence bundle was active for this audit.", "body")]
    story += [PageBreak(), P("Detailed findings", "h1"),
              P("Each finding states what was found, why it matters, the configuration lines that prove it and the recommended action. "
                "Credentials in evidence are redacted.", "body")]
    for s in SEVERITIES:
        items = [(d, f) for d, f in m["pairs"] if f.severity == s]
        if not items:
            continue
        story += [CondPageBreak(45 * mm), table([[P(f"{sev_label(s)}&nbsp;&nbsp;<font color='#6c7682'>{len(items)} finding{'s' if len(items) != 1 else ''}</font>", "h2")]],
                                               [width], header=False, extra=[("LINEBELOW", (0, 0), (-1, 0), 1.2, ink)])]
        for d, f in items:
            ev = [escape(str(x)[:240]).replace(" ", "&nbsp;") for x in evidence_with_lines(f)[:PDF_EVIDENCE_LINES]] or ["No evidence excerpt was produced for this check."]
            if len(f.evidence) > PDF_EVIDENCE_LINES:
                ev.append(f"… {len(f.evidence) - PDF_EVIDENCE_LINES} more line(s) in the HTML and Excel reports")
            clip = lambda v, n=1400: escape(v if len(v) <= n else v[:n] + "…")
            head = [[P(f"<font name='Courier' size=8 color='#6c7682'>{escape(f.rule_id)}</font><br/>{escape(f.title)}", "ftitle"), ""],
                    [P(f"{sev_label(f.severity)}&nbsp;&nbsp;&nbsp;<b>Device</b> {escape(device_name(d))}&nbsp;&nbsp;&nbsp;<b>Section</b> "
                       f"<font name='Courier'>{escape(f.section or 'global')}</font>&nbsp;&nbsp;&nbsp;<b>ID</b> <font name='Courier'>{escape(f.finding_id)}</font>", "small"), ""]]
            body = [[P("What we found", "label"), P(clip(f.description), "cell")],
                    [P("Why it matters", "label"), P(clip(f.impact), "cell")]]
            for i in range(0, len(ev), 6):
                body.append([P("Evidence" if i == 0 else "", "label"), P("<br/>".join(ev[i:i + 6]), "mono")])
            refs = "; ".join(f"{k}: {', '.join(v)}" for k, v in f.compliance_refs.items() if v) or "Not mapped"
            fix = f.remediation or {}
            body += [[P("Recommended action", "label"), P(f"<b>{clip(f.recommendation)}</b>", "cell")]]
            if fix.get("commands"):
                body += [[P("Suggested commands", "label"), P("<br/>".join(escape(c).replace(" ", "&nbsp;") for c in fix["commands"][:24]), "mono")],
                         [P("", "label"), P("Not validated on a device; replace placeholders and test in a change window."
                                            + (" May lock out administrators: keep console access." if fix.get("lockout_risk") else ""), "small")]]
            body += [
                     [P("Workflow", "label"), P(f"{escape(f.status)}; owner {escape(f.assigned_to or 'unassigned')}; verification {escape(f.verification_status)}"
                                               + (f"<br/>Note: {escape(f.analyst_note)}" if f.analyst_note else ""), "cell")],
                     [P("References", "label"), P(escape(refs), "small")]]
            card = Table(head + body, colWidths=[width * .2, width * .8], splitByRow=1)
            ev_rows = [i for i, r in enumerate(head + body) if r[0].text in ("Evidence", "") and i >= 4]
            card.setStyle(TableStyle([
                ("SPAN", (0, 0), (1, 0)), ("SPAN", (0, 1), (1, 1)), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LINEBELOW", (0, 1), (-1, 1), 0.4, rule), ("LINEBELOW", (0, -1), (-1, -1), 0.6, rule),
                *[("BACKGROUND", (1, r), (1, r), wash) for r in ev_rows],
                *[("LEFTPADDING", (1, r), (1, r), 6) for r in ev_rows],
            ]))
            story += [KeepTogether([card]) if len(ev) <= 12 else card, Spacer(1, 4 * mm)]

    # ---------------------------------------------------------------- coverage
    cov, covc = m["coverage"], m["coverage_counts"]
    story += [PageBreak(), P("Control coverage", "h1"),
              P("How much of the control catalogue the automated checks could decide. A control passes only when it applies and its "
                "check passes; manual review and not assessed are never counted as passes.", "body")]
    story += [table([[P(str(int(covc.get(x, 0))), "kpi") for x in COVERAGE_STATUSES[:4]],
                     [P(escape(x.lower()), "small") for x in COVERAGE_STATUSES[:4]]], [width / 4] * 4, header=False,
                    extra=[("LINEABOVE", (0, 0), (-1, 0), 0.6, rule), ("LINEBELOW", (0, 1), (-1, 1), 0.6, rule),
                           ("LINEBELOW", (0, 0), (-1, 0), 0, colors.white)])]
    if cov.get("domains"):
        rows = [[P("Domain", "th")] + [P(x, "th") for x in COVERAGE_STATUSES]]
        rows += [[P(escape(dom), "cell")] + [P(str(v.get(x) or "–"), "cell") for x in COVERAGE_STATUSES] for dom, v in cov["domains"].items()]
        story += [Spacer(1, 3 * mm), table(rows, [width * .3] + [width * .14] * 5, extra=[("ALIGN", (1, 0), (-1, -1), "RIGHT")])]
    if m["manual_items"]:
        story += [P("Items for analyst review", "h2")]
        story += [P(f"<b>{escape(c.get('title'))}</b> ({escape(device_name(d))}): {escape(c.get('reason'))}", "cell") for d, c in m["manual_items"]]
    for d in result.files:
        if not d.coverage:
            continue
        rows = [[P("Control", "th"), P("Domain", "th"), P("Status", "th")]]
        rows += [[P(f"<font name='Courier' size=7.5>{escape(c.get('control_id'))}</font> {escape(c.get('title'))}", "cell"), P(escape(c.get("domain")), "cell"),
                  P(f"<font color='{COVERAGE_COLOURS.get(c.get('status'), '#555')}'>&#9632;</font> {escape(c.get('status'))}", "cell")] for c in d.coverage]
        story += [CondPageBreak(40 * mm), P(f"Control register: {escape(device_name(d))}", "h2"), table(rows, [width * .58, width * .22, width * .2])]

    # ---------------------------------------------------------------- CIS Benchmark
    cis_devs = cis_devices(result)
    if cis_devs:
        story += [PageBreak(), P("CIS Benchmark compliance", "h1"),
                  P("Each device is evaluated against the CIS Benchmark for its platform and software release. The score is passed / (passed + failed) "
                    "automated recommendations; manual-review and not-applicable items are excluded. Titles appear only when the benchmark PDF has been imported.", "body")]
        for d in cis_devs:
            c, sm = d.cis, d.cis["summary"]
            sc = lambda k: f"{sm[k]['score']}%" if sm.get(k, {}).get("score") is not None else "n/a"
            story += [CondPageBreak(40 * mm), P(f"{escape(device_name(d))}: {escape(c['name'])} v{escape(c['version'])}", "h2"),
                      P(f"Level 1 score <b>{sc('level1')}</b> &nbsp; Level 1 + 2 score <b>{sc('level2')}</b> &nbsp; {sm['all']['pass']} pass, {sm['all']['fail']} fail, "
                        f"{sm['all']['manual']} manual review, {sm['all']['not_applicable']} not applicable", "body")]
            rows = [[P("Rec.", "th"), P("Title", "th"), P("L", "th"), P("Result", "th"), P("Why", "th")]]
            rows += [[P(f"<font name='Courier' size=7.5>{escape(r['id'])}</font>", "small"), P(escape(r.get("title") or ""), "small"), P(str(r["level"]), "small"),
                      P(f"<font color='{CIS_COLOURS.get(r['status'], '#555')}'>&#9632;</font> {CIS_STATUS.get(r['status'], r['status'])}", "small"),
                      P(escape(r["reason"])[:300], "small")] for r in c["results"]]
            story += [table(rows, [width * .1, width * .32, width * .05, width * .15, width * .38])]
        story += [Spacer(1, 2 * mm), P(escape(cis_attribution()), "small")]

    # ---------------------------------------------------------------- configuration documentation
    docs = [(d, d.config_doc) for d in result.files if d.config_doc and not d.config_doc.get("error")]
    if docs:
        story += [PageBreak(), P("Configuration documentation", "h1"),
                  P("What is configured on each device. Secret values are never shown; credentials are described by how they are stored.", "body")]
        for d, doc in docs:
            story += [CondPageBreak(40 * mm), P(escape(device_name(d)), "h2")]
            for key, label, cols in DOC_TABLES:
                rows = doc.get(key) or []
                if not rows:
                    continue
                head = [P(h, "th") for _, h in cols]
                body = [[P(escape(str(r.get(k, "")))[:300], "small") for k, _ in cols] for r in rows[:200]]
                story += [CondPageBreak(25 * mm), P(f"{label} ({len(rows)})", "label"), table([head] + body, [width / len(cols)] * len(cols))]

    # ---------------------------------------------------------------- method and index
    story += [PageBreak(), P("Method and limitations", "h1"),
              P("NetAudit Pro parsed each configuration backup offline. No device was contacted and nothing was changed. Checks evaluate "
                "configuration context: every VTY range, interface, routing process and access list is assessed on its own, defaults hidden "
                "by the running configuration are modelled, and access lists are analysed as traffic filters only where they are applied to interfaces.", "body"),
              P("Findings are configuration evidence, not proof of exploitability. Validate them against the exact hardware, software release and "
                "network design. Framework references are indicative crosswalks, not compliance claims. Vulnerability matches depend on the "
                "intelligence bundle in use and on the version string in the configuration. DISA STIG checklists are exported separately.", "body"),
              P("What was checked: every rule for each device's platform recorded an explicit result ("
                + escape(", ".join(f"{v} {k.lower().replace('_', ' ')}" for k, v in (result.rule_outcomes or {}).items() if v)) + "). "
                + (("Not completed or not assessed: " + escape("; ".join(f"{r['rule_id']} on {device_name(d)}" for d, r in rule_limits(result)[:40])) + ".")
                   if rule_limits(result) else "No rule failed to complete."), "body"),
              P("Risk score: 100 × (1 − ∏(1 − f)) over open findings, with f = 0.40 critical, 0.20 high, 0.07 medium and 0.02 low. "
                "The rating is the most severe open finding.", "body"),
              P("Severity classification", "h2")]
    rows = [[P("Severity", "th"), P("Meaning", "th"), P("Score factor", "th")]]
    rows += [[P(sev_label(sv), "cell"), P(escape(text), "cell"), P(f"{factor:.2f}", "cell")] for sv, text, factor in m["severity_guide"]]
    story += [table(rows, [width * .18, width * .66, width * .16])]
    story += [CondPageBreak(50 * mm), P("Framework reference summary", "h2"),
              P("Number of findings that carry a reference to each framework. These are indicative crosswalks, not evidence of compliance or certification.", "body")]
    if m["frameworks"]:
        rows = [[P("Framework", "th"), P("Findings with a reference", "th")]]
        rows += [[P(escape(k), "cell"), P(str(v), "cell")] for k, v in m["frameworks"]]
        story += [table(rows, [width * .7, width * .3])]
    else:
        story += [P("No framework references were recorded for this audit.", "body")]
    story += [PageBreak(), P("Appendix: findings index", "h1")]
    rows = [[P("Finding ID", "th"), P("Rule", "th"), P("Title", "th"), P("Severity", "th"), P("Device", "th"), P("Status", "th")]]
    rows += [[P(escape(f.finding_id), "mono"), P(escape(f.rule_id), "mono"), P(escape(f.title), "cell"), P(sev_label(f.severity), "cell"),
              P(escape(device_name(d)), "cell"), P(escape(f.status), "cell")] for d, f in m["pairs"]]
    story += [table(rows, [width * .17, width * .11, width * .34, width * .13, width * .14, width * .11])]

    # ---------------------------------------------------------------- page furniture with "Page X of Y"
    class NumberedCanvas(rl_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._pages = []

        def showPage(self):
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._pages)
            for state in self._pages:
                self.__dict__.update(state)
                if self._pageNumber > 1:
                    self.setFont("Helvetica", 7.5)
                    self.setFillColor(muted)
                    self.setStrokeColor(rule)
                    self.line(17 * mm, 13 * mm, A4[0] - 17 * mm, 13 * mm)
                    self.drawString(17 * mm, 9 * mm, f"NetAudit Pro security assessment, confidential. {', '.join(devices[:2])}"[:110])
                    self.drawRightString(A4[0] - 17 * mm, 9 * mm, f"Page {self._pageNumber} of {total}")
                super().showPage()
            super().save()

    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=17 * mm, rightMargin=17 * mm, topMargin=16 * mm, bottomMargin=19 * mm,
                            title="Network configuration security assessment", author="NetAudit Pro", subject=result.audit_id)
    doc.build(story, canvasmaker=NumberedCanvas)
    return out.getvalue()
