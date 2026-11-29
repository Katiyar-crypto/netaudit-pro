"""Self-contained HTML assessment report (screen + print), no external resources."""
from __future__ import annotations

import html

from .models import AuditResult
from .report_model import (COVERAGE_COLOURS, COVERAGE_STATUSES, SEVERITIES, SEVERITY_COLOURS, build, device_name,
                           CIS_COLOURS, CIS_STATUS, DOC_TABLES, cis_attribution, cis_devices, evidence_with_lines, human_date, rule_limits,
                           vulnerabilities)

e = lambda v: html.escape(str(v if v is not None else ""))


def _sev_badge(sev: str) -> str:
    return f'<span class="sev sev-{sev.lower()}"><i aria-hidden="true"></i>{e(sev)}</span>'


def _anchor(f) -> str:
    return f"f-{e(f.finding_id or f.rule_id).lower()}"


def _severity_bar(counts) -> str:
    total = sum(counts.values()) or 1
    segs = "".join(
        f'<span class="seg" style="flex:{counts[s]};background:{SEVERITY_COLOURS[s]}" title="{e(s)}: {counts[s]}"></span>'
        for s in SEVERITIES if counts[s])
    legend = "".join(f'<li><i style="background:{SEVERITY_COLOURS[s]}"></i>{e(s)} <b>{counts[s]}</b></li>' for s in SEVERITIES)
    return (f'<div class="sevbar" role="img" aria-label="Findings by severity">{segs or "<span class=seg-empty></span>"}</div>'
            f'<ul class="legend">{legend}</ul>') if total else ""


def _legend(counts) -> str:
    return '<ul class="legend">' + "".join(
        f'<li><i style="background:{SEVERITY_COLOURS[s]}"></i>{e(s)} <b>{counts[s]}</b></li>' for s in SEVERITIES) + "</ul>"


def _strip(pairs) -> str:
    """Posture strip: one mark per finding, most severe first."""
    marks = "".join(
        f'<a class="tick" href="#{_anchor(f)}" style="background:{SEVERITY_COLOURS.get(f.severity, "#999")}" '
        f'title="{e(f.severity)}: {e(f.title)} ({e(device_name(d))})"></a>' for d, f in pairs)
    if not marks:
        return '<p class="strip-empty">No open findings.</p>'
    return f'<div class="strip" aria-label="Every finding, most severe first">{marks}</div>'


def _finding_card(d, f) -> str:
    evidence = "\n".join(e(x) for x in evidence_with_lines(f)) or "No evidence excerpt was produced for this check."
    fix = f.remediation or {}
    fix_html = ""
    if fix.get("commands"):
        fix_html = (f'<section class="wide"><h5>Suggested commands</h5><pre>{e(chr(10).join(fix["commands"]))}</pre>'
                    f'<p class="note"><b>Not validated on a device.</b> Replace placeholders and test in a change window.'
                    f'{" May lock out administrators: keep console access." if fix.get("lockout_risk") else ""}'
                    f'{" " + e(fix["caution"]) if fix.get("caution") else ""}</p></section>')
    refs = "".join(f"<li><b>{e(k)}</b> {e(', '.join(v))}</li>" for k, v in f.compliance_refs.items() if v) or "<li>Not mapped</li>"
    workflow = [("Status", f.status), ("Owner", f.assigned_to or "Unassigned"), ("Verification", f.verification_status)]
    notes = ""
    if f.analyst_note:
        notes += f"<p class='note'><b>Analyst note.</b> {e(f.analyst_note)}</p>"
    if f.verification_evidence:
        notes += f"<p class='note'><b>Verification evidence.</b> {e(f.verification_evidence)}</p>"
    search = e(" ".join([f.rule_id, f.title, f.category, device_name(d), f.section, f.description]).lower())
    return f"""
<article class="finding" id="{_anchor(f)}" data-sev="{e(f.severity)}" data-status="{e(f.status)}" data-device="{e(device_name(d))}" data-text="{search}">
  <header>
    <div class="ftitle"><code>{e(f.rule_id)}</code><h4>{e(f.title)}</h4></div>
    {_sev_badge(f.severity)}
  </header>
  <dl class="meta">
    <div><dt>Device</dt><dd>{e(device_name(d))}</dd></div>
    <div><dt>Affected section</dt><dd><code>{e(f.section or "global")}</code></dd></div>
    <div><dt>Category</dt><dd>{e(f.category)}</dd></div>
    <div><dt>Finding ID</dt><dd><code>{e(f.finding_id)}</code></dd></div>
    {f'<div><dt>Priority</dt><dd>{e(f.priority_band)} ({f.priority_score})</dd></div>' if f.priority_band else ''}
    {f'<div><dt>First seen</dt><dd>{e(human_date(f.first_seen))}</dd></div>' if f.first_seen else ''}
    {f'<div><dt>Due</dt><dd>{e(f.due_date)}</dd></div>' if f.due_date else ''}
  </dl>
  <div class="body">
    <section><h5>What we found</h5><p>{e(f.description)}</p></section>
    <section><h5>Why it matters</h5><p>{e(f.impact)}</p></section>
    <section class="wide"><h5>Configuration evidence <small>(line numbers refer to the uploaded file)</small></h5><pre>{evidence}</pre></section>
    <section class="wide fix"><h5>Recommended action</h5><p>{e(f.recommendation)}</p></section>
    {fix_html}
  </div>
  <footer>
    <ul class="wf">{''.join(f'<li><span>{e(k)}</span>{e(v)}</li>' for k, v in workflow)}</ul>
    <details class="refs"><summary>Framework references</summary><ul>{refs}</ul></details>
    {notes}
  </footer>
</article>"""


CSS = r"""
:root{--ink:#18212c;--ink-2:#46515e;--muted:#6c7682;--rule:#d9dee5;--wash:#f3f5f8;--paper:#fff;--accent:#2456c4;
--sans:"IBM Plex Sans","Segoe UI",system-ui,-apple-system,Arial,sans-serif;--mono:"IBM Plex Mono",Consolas,"Cascadia Mono",Menlo,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--wash);color:var(--ink);font:15px/1.55 var(--sans);-webkit-font-smoothing:antialiased}
a{color:var(--accent)}code{font:0.86em var(--mono)}
.layout{display:grid;grid-template-columns:260px minmax(0,1fr);max-width:1240px;margin:0 auto;gap:28px;padding:24px}
nav.side{position:sticky;top:16px;align-self:start;max-height:calc(100vh - 32px);overflow:auto;font-size:13.5px}
nav.side .brand{font-weight:600;margin:0 0 14px}nav.side ol{list-style:none;margin:0 0 18px;padding:0;border-left:2px solid var(--rule)}
nav.side li a{display:block;padding:4px 12px;color:var(--ink-2);text-decoration:none}nav.side li a:hover{color:var(--accent)}
.filters{border-top:1px solid var(--rule);padding-top:14px}.filters h3{font-size:13.5px;margin:0 0 8px}
.filters label{display:flex;align-items:center;gap:8px;padding:2px 0;cursor:pointer}
.filters select,.filters input[type=search]{width:100%;margin:6px 0 10px;padding:7px 9px;border:1px solid var(--rule);border-radius:6px;font:inherit;background:#fff}
.filters .count{color:var(--muted);margin:4px 0 12px}
button.print{width:100%;padding:9px;border:1px solid var(--accent);background:var(--accent);color:#fff;border-radius:6px;font:600 13.5px var(--sans);cursor:pointer}
button.print:focus-visible,a:focus-visible,select:focus-visible,input:focus-visible,summary:focus-visible{outline:3px solid #9cb6ee;outline-offset:2px}
main.doc{background:var(--paper);border:1px solid var(--rule);border-radius:4px;padding:56px 64px;min-width:0}
.cover{border-bottom:3px solid var(--ink);padding-bottom:32px;margin-bottom:40px}
.cover .kicker{color:var(--ink-2);margin:0 0 28px;font-weight:500}
.cover h1{font-size:40px;line-height:1.1;margin:0 0 10px;font-weight:600;letter-spacing:-0.01em;max-width:18ch}
.cover .scope{color:var(--ink-2);margin:0 0 36px;font-size:17px}
.rating{display:grid;grid-template-columns:auto 1fr;gap:10px 36px;align-items:end}
.rating .band{font-size:56px;line-height:1;font-weight:600}.rating .band small{display:block;font-size:14px;font-weight:500;color:var(--ink-2);margin-top:8px}
.rating .score{font:600 22px var(--sans)}.rating .score span{color:var(--muted);font-weight:400;font-size:15px}
.strip-empty{margin:28px 0 6px;color:var(--muted)}.strip{display:flex;gap:2px;height:30px;margin:28px 0 6px}.strip .tick{flex:1 1 0;min-width:2px;border-radius:2px 2px 0 0}
.strip-caption{color:var(--muted);font-size:13px;margin:8px 0 0}
dl.facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:32px 0 0}
dl.facts dt{color:var(--muted);font-size:12.5px}dl.facts dd{margin:2px 0 0;font-weight:500;overflow-wrap:anywhere}
h2{font-size:26px;line-height:1.2;margin:56px 0 16px;font-weight:600;letter-spacing:-0.005em;scroll-margin-top:16px}
h3{font-size:18px;margin:32px 0 10px;font-weight:600}
p{max-width:75ch}.lead p{font-size:16.5px;margin:0 0 12px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);border-top:1px solid var(--rule);border-bottom:1px solid var(--rule);margin:28px 0}
.kpis div{padding:16px 16px 16px 0}.kpis div+div{padding-left:16px;border-left:1px solid var(--rule)}
.kpis b{display:block;font-size:30px;line-height:1.1;font-weight:600}.kpis span{color:var(--ink-2);font-size:13.5px}
.sevbar{display:flex;gap:2px;height:14px;margin:6px 0 10px}.sevbar .seg{border-radius:2px}.seg-empty{flex:1;background:var(--rule)}
ul.legend{list-style:none;display:flex;flex-wrap:wrap;gap:6px 20px;padding:0;margin:0;font-size:13.5px;color:var(--ink-2)}
ul.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}ul.legend b{color:var(--ink)}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:10px 0 18px}
th{text-align:left;font-weight:600;color:var(--ink-2);border-bottom:2px solid var(--ink);padding:8px 10px 8px 0;vertical-align:bottom}
td{border-bottom:1px solid var(--rule);padding:9px 10px 9px 0;vertical-align:top}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}td.zero{color:#b5bcc5}
tr.total td{font-weight:600;border-bottom:2px solid var(--ink)}
.sev{display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:13px;white-space:nowrap}
.sev i{width:10px;height:10px;border-radius:2px;display:inline-block}
.sev-critical i{background:#b3261e}.sev-high i{background:#d4581a}.sev-medium i{background:#c08a00}.sev-low i{background:#3d6fb0}.sev-informational i{background:#7b8490}
.group-head{display:flex;align-items:baseline;gap:12px;border-bottom:2px solid var(--ink);padding-bottom:6px;margin:40px 0 0}
.group-head h3{margin:0}.group-head span{color:var(--muted)}
article.finding{border-bottom:1px solid var(--rule);padding:22px 0 18px}
article.finding header,dl.meta{break-after:avoid}.body section{break-inside:avoid}
article.finding header{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}
.ftitle code{color:var(--muted);font-size:12.5px}.ftitle h4{font-size:18px;line-height:1.3;margin:2px 0 0;font-weight:600}
dl.meta{display:flex;flex-wrap:wrap;gap:6px 28px;margin:10px 0 14px;font-size:13px}
dl.meta dt{color:var(--muted);display:inline}dl.meta dd{display:inline;margin:0 0 0 6px}
.body{display:grid;grid-template-columns:1fr 1fr;gap:4px 32px}.body .wide{grid-column:1/-1}
h5{font-size:13px;color:var(--ink-2);margin:10px 0 4px;font-weight:600}.body p{margin:0}
pre{margin:0;background:#f4f6f9;border:1px solid var(--rule);border-left:3px solid #9aa4b1;border-radius:4px;padding:10px 12px;font:12.5px/1.55 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;max-height:340px;overflow:auto}
.fix p{border-left:3px solid var(--accent);padding:2px 0 2px 12px}
footer ul.wf{list-style:none;display:flex;flex-wrap:wrap;gap:4px 24px;padding:0;margin:14px 0 6px;font-size:13px}
footer ul.wf span{color:var(--muted);margin-right:6px}
details.refs{font-size:13px;color:var(--ink-2)}details.refs summary{cursor:pointer;color:var(--accent)}details.refs ul{margin:6px 0 0;padding-left:18px}
p.note{font-size:13.5px;background:var(--wash);padding:8px 12px;border-radius:4px;margin:8px 0 0}
.chip{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid}
.callout{border:1px solid var(--rule);border-left:4px solid var(--ink-2);padding:12px 16px;border-radius:4px;background:var(--wash);max-width:75ch}
details.register{border-top:1px solid var(--rule);padding:10px 0}details.register summary{cursor:pointer;font-weight:600}
.hidden{display:none!important}.empty-filter{color:var(--muted);padding:24px 0}
@media (max-width:980px){.layout{grid-template-columns:1fr;padding:12px}nav.side{position:static;max-height:none}main.doc{padding:28px 20px}
dl.facts,.kpis{grid-template-columns:repeat(2,1fr)}.body{grid-template-columns:1fr}.cover h1{font-size:30px}.rating .band{font-size:42px}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
@page{size:A4;margin:16mm 15mm 18mm;@bottom-left{content:"NetAudit Pro security assessment, confidential";font:8pt var(--sans);color:#6c7682}
@bottom-right{content:"Page " counter(page) " of " counter(pages);font:8pt var(--sans);color:#6c7682}}
@page:first{@bottom-left{content:none}@bottom-right{content:none}}
@media print{body{background:#fff;font-size:10.5pt}.layout{display:block;padding:0;max-width:none}nav.side{display:none}
main.doc{border:0;padding:0}.cover{min-height:250mm;display:flex;flex-direction:column;justify-content:center;border-bottom:0}
h2{margin-top:28pt}h2.page{break-before:page;margin-top:0}.group-head{break-after:avoid}pre{max-height:none;overflow:visible}
a{color:inherit;text-decoration:none}.finding.hidden,.group.hidden{display:block!important}details.refs ul{display:block}}
"""

JS = r"""
(function(){
  const cards=[...document.querySelectorAll('article.finding')];
  const groups=[...document.querySelectorAll('.group')];
  const sev=[...document.querySelectorAll('input[name=sev]')];
  const status=document.getElementById('f-status'), device=document.getElementById('f-device'), q=document.getElementById('f-q');
  const out=document.getElementById('f-count'), empty=document.getElementById('f-empty');
  function apply(){
    const on=new Set(sev.filter(x=>x.checked).map(x=>x.value)); const s=status.value, d=device.value, t=q.value.trim().toLowerCase();
    let shown=0;
    cards.forEach(c=>{const ok=on.has(c.dataset.sev)&&(!s||(s==='open'?!['Closed','False Positive'].includes(c.dataset.status):c.dataset.status===s))&&(!d||c.dataset.device===d)&&(!t||c.dataset.text.includes(t));
      c.classList.toggle('hidden',!ok); if(ok) shown++;});
    groups.forEach(g=>g.classList.toggle('hidden',!g.querySelector('article.finding:not(.hidden)')));
    out.textContent='Showing '+shown+' of '+cards.length+' findings'; empty.classList.toggle('hidden',shown>0);
  }
  [...sev,status,device].forEach(x=>x.addEventListener('change',apply)); q.addEventListener('input',apply);
  document.getElementById('print').addEventListener('click',()=>window.print());
  window.addEventListener('beforeprint',()=>document.querySelectorAll('details').forEach(d=>d.open=true));
  apply();
})();
"""


def to_html(result: AuditResult) -> str:
    m = build(result)
    pairs, counts, open_counts = m["pairs"], m["counts"], m["open_counts"]
    devices = sorted({device_name(d) for d in result.files})
    cov, covc = m["coverage"], m["coverage_counts"]

    facts = [("Assessment ID", f"<code>{e(result.audit_id)}</code>"), ("Generated", e(m["generated"])),
             ("Audit profile", e(result.profile_name)), ("Devices", e(len(result.files)))]
    cover = f"""
<section class="cover" id="cover">
  <p class="kicker">NetAudit Pro offline configuration assessment</p>
  <h1>Network configuration security assessment</h1>
  <p class="scope">{e(', '.join(devices[:4]))}{e(f' and {len(devices) - 4} more') if len(devices) > 4 else ''}</p>
  <div class="rating">
    <div class="band">{e(result.risk_level)}<small>Overall risk rating</small></div>
    <div class="score">{result.risk_score} <span>of 100 risk score</span></div>
  </div>
  {_strip(m['open_pairs'])}
  {_legend(open_counts)}
  <p class="strip-caption">Each mark is one open finding, most severe first. Select a mark to jump to it.</p>
  <dl class="facts">{''.join(f'<div><dt>{k}</dt><dd>{v}</dd></div>' for k, v in facts)}</dl>
</section>"""

    hi = open_counts["Critical"] + open_counts["High"]
    kpis = [(len(m["open_pairs"]), "open findings"), (hi, "critical or high"),
            (f"{float(cov.get('coverage_percent', 0)):.0f}%", "of applicable controls checked automatically"),
            (m["closed"], "closed or marked false positive")]
    top_rows = "".join(
        f'<tr><td>{_sev_badge(f.severity)}</td><td><a href="#{_anchor(f)}">{e(f.title)}</a><br><small>{e(f.impact)}</small></td>'
        f'<td>{e(device_name(d))}</td><td><code>{e(f.section or "global")}</code></td></tr>' for d, f in m["top"])
    summary = f"""
<h2 class="page" id="summary">Executive summary</h2>
<div class="lead">{''.join(f'<p>{e(x)}</p>' for x in m['narrative'])}</div>
<div class="kpis">{''.join(f'<div><b>{v}</b><span>{e(t)}</span></div>' for v, t in kpis)}</div>
<h3>Most significant issues</h3>
{f'<table><thead><tr><th>Severity</th><th>Issue and impact</th><th>Device</th><th>Section</th></tr></thead><tbody>{top_rows}</tbody></table>' if top_rows else '<p>No open issues above informational severity.</p>'}"""

    domain_rows = "".join(
        f"<tr><td>{e(dom)}</td>" + "".join(
            f'<td class="num{" zero" if not c[s] else ""}">{c[s] or "–"}</td>' for s in SEVERITIES)
        + f'<td class="num"><b>{sum(c.values())}</b></td></tr>' for dom, c in m["domains"])
    total_row = '<tr class="total"><td>Total</td>' + "".join(f'<td class="num">{counts[s]}</td>' for s in SEVERITIES) + f'<td class="num">{len(pairs)}</td></tr>'
    domains = f"""
<h2 id="domains">Findings by security domain</h2>
<p>Where the weaknesses concentrate. Counts include every finding, open or closed.</p>
<table><thead><tr><th>Domain</th>{''.join(f'<th class="num">{s}</th>' for s in SEVERITIES)}<th class="num">Total</th></tr></thead>
<tbody>{domain_rows}{total_row}</tbody></table>"""

    def sev_counts(d):
        return " ".join(f'{_sev_badge(s)} {sum(1 for f in d.findings if f.severity == s)}' for s in SEVERITIES[:4]
                        if any(f.severity == s for f in d.findings)) or "None"
    dev_rows = "".join(
        f"<tr><td><b>{e(device_name(d))}</b><br><small>{e(d.filename)}</small></td>"
        f"<td>{e(d.device_facts.get('os_name') or d.vendor)} {e(d.device_facts.get('os_build') or d.device_facts.get('os_version') or '')}"
        f"<br><small>{e(d.device_facts.get('model') or 'Model not identified')}</small></td>"
        f"<td>{e(d.device_facts.get('serial_number') or 'Not identified')}</td><td>{sev_counts(d)}</td>"
        f'<td class="num">{d.risk_score}<br><small>{e(d.risk_level)}</small></td></tr>' for d in result.files)
    devices_html = f"""
<h2 id="devices">Devices in scope</h2>
<table><thead><tr><th>Device</th><th>Platform</th><th>Serial</th><th>Findings</th><th class="num">Risk</th></tr></thead><tbody>{dev_rows}</tbody></table>"""

    vrows = vulnerabilities(result)
    vs = result.vulnerability_summary or {}
    if vrows:
        vbody = "".join(
            f"<tr><td><b>{e(v['status_label'])}</b>{'<br><span class=chip style=color:#b3261e;border-color:currentColor>Known exploited</span>' if v.get('kev') else ''}"
            f"{'<br><small>Exploit class ' + e(v['exploit_class']) + (', EPSS ' + format(v['epss'], '.3f') if v.get('epss') is not None else '') + (', exploits: ' + e(', '.join(v['exploits'])) if v.get('exploits') else '') + '</small>' if v.get('exploit_class') else ''}</td>"
            f"<td><code>{e(v['vuln_id'])}</code>{'<br><small>' + e(', '.join(v['cves'][:4])) + '</small>' if v.get('cves') and v['cves'] != [v['vuln_id']] else ''}</td>"
            f"<td>{e(v['title'])}<br><small>{e(v['reason'])}</small></td><td class=num>{e(v.get('cvss_score') if v.get('cvss_score') is not None else '–')}</td>"
            f"<td>{e(device_name(d))}<br><small>{e(v['version'])}</small></td><td><small>{e(', '.join(v.get('fixed_versions', [])[:4]) or '–')}</small></td>"
            f"<td>{e(v.get('workflow_status', 'Open'))}</td></tr>" for d, v in vrows)
        vulns_html = f"""
<h2 class="page" id="vulns">Software vulnerabilities</h2>
<p>Advisories whose affected versions include the software version found in each configuration, from intelligence bundle {e(vs.get('bundle_version') or '')} ({e(human_date(vs.get('bundle_created') or ''))}). <b>Affected</b> means the version and every listed feature prerequisite match; <b>version affected, feature use not verified</b> means the advisory's prerequisites were not evaluated, so confirm them against the advisory.</p>
<div class="kpis"><div><b>{vs.get('matched', 0)}</b><span>matched advisories</span></div><div><b>{vs.get('kev', 0)}</b><span>known exploited (CISA KEV)</span></div><div><b>{vs.get('critical', 0)}</b><span>CVSS 9.0 or higher</span></div></div>
<table><thead><tr><th>Status</th><th>Advisory</th><th>Title and basis</th><th class="num">CVSS</th><th>Device and version</th><th>Fixed in</th><th>Workflow</th></tr></thead><tbody>{vbody}</tbody></table>"""
    elif vs.get("evaluated"):
        vulns_html = f'<h2 id="vulns">Software vulnerabilities</h2><p>No advisory in intelligence bundle {e(vs.get("bundle_version") or "")} lists the software versions found. {e(" ".join(vs.get("notes", [])))}</p>'
    else:
        vulns_html = '<h2 id="vulns">Software vulnerabilities</h2><p>Not evaluated: no vulnerability intelligence bundle was active for this audit.</p>'

    groups = []
    for s in SEVERITIES:
        items = [(d, f) for d, f in pairs if f.severity == s]
        if items:
            groups.append(f'<div class="group"><div class="group-head"><h3>{e(s)}</h3><span>{len(items)} finding{"s" if len(items) != 1 else ""}</span></div>'
                          + "".join(_finding_card(d, f) for d, f in items) + "</div>")
    findings = f"""
<h2 class="page" id="findings">Detailed findings</h2>
<p>Each finding states what was found, why it matters, the configuration lines that prove it and the recommended action. Credentials in evidence are redacted.</p>
{''.join(groups)}<p class="empty-filter hidden" id="f-empty">No findings match the current filters.</p>"""

    cov_domain_rows = "".join(
        f"<tr><td>{e(dom)}</td>" + "".join(f'<td class="num{" zero" if not vals.get(st) else ""}">{vals.get(st) or "–"}</td>' for st in COVERAGE_STATUSES) + "</tr>"
        for dom, vals in (cov.get("domains") or {}).items())
    registers = "".join(
        f'<details class="register"><summary>{e(device_name(d))}: control register ({len(d.coverage)} controls)</summary>'
        f'<table><thead><tr><th>Control</th><th>Domain</th><th>Status</th><th>Basis</th></tr></thead><tbody>'
        + "".join(f'<tr><td><code>{e(c.get("control_id"))}</code> {e(c.get("title"))}</td><td>{e(c.get("domain"))}</td>'
                  f'<td><span class="chip" style="color:{COVERAGE_COLOURS.get(c.get("status"), "#555")};border-color:currentColor">{e(c.get("status"))}</span></td>'
                  f'<td><small>{e(c.get("reason"))}</small></td></tr>' for c in d.coverage)
        + "</tbody></table></details>" for d in result.files if d.coverage)
    manual = "".join(f"<li><b>{e(c.get('title'))}</b> ({e(device_name(d))}): {e(c.get('reason'))}</li>" for d, c in m["manual_items"])
    coverage = f"""
<h2 class="page" id="coverage">Control coverage</h2>
<p>How much of the control catalogue the automated checks could actually decide. A control passes only when it applies and its check passes; manual review and not assessed are never counted as passes.</p>
<div class="kpis">{''.join(f'<div><b>{int(covc.get(st, 0))}</b><span>{e(st.lower())}</span></div>' for st in COVERAGE_STATUSES[:4])}</div>
{f'<table><thead><tr><th>Domain</th>{"".join(f"<th class=num>{e(st)}</th>" for st in COVERAGE_STATUSES)}</tr></thead><tbody>{cov_domain_rows}</tbody></table>' if cov_domain_rows else '<p>This audit record predates control coverage.</p>'}
{registers}
<h3>Items for analyst review</h3>
{f'<ul>{manual}</ul>' if manual else '<p>No controls require manual review.</p>'}
<h3>Framework reference summary</h3>
<p>Number of findings that carry a reference to each framework. These are indicative crosswalks to help plan remediation and audits, not evidence of compliance or certification.</p>
{('<table><thead><tr><th>Framework</th><th class="num">Findings with a reference</th></tr></thead><tbody>' + "".join(f'<tr><td>{e(k)}</td><td class="num">{v}</td></tr>' for k, v in m["frameworks"]) + '</tbody></table>') if m["frameworks"] else '<p>No framework references were recorded for this audit.</p>'}"""

    limits = rule_limits(result)
    doc_parts = []
    for d in result.files:
        doc = d.config_doc or {}
        tables = []
        for key, label, cols in DOC_TABLES:
            rows = doc.get(key) or []
            if not rows:
                continue
            tables.append(f"<h4>{e(label)} ({len(rows)})</h4><table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for _, h in cols) + "</tr></thead><tbody>"
                          + "".join("<tr>" + "".join(f"<td>{e(r.get(k, ''))}</td>" for k, _ in cols) + "</tr>" for r in rows) + "</tbody></table>")
        if tables:
            doc_parts.append(f'<details class="register"><summary>{e(device_name(d))}: configuration documentation</summary>{"".join(tables)}</details>')
    config_doc_html = ('<h2 class="page" id="configuration">Configuration documentation</h2>'
                       '<p>What is configured on each device, for reference during review and remediation. Secret values are never shown; credentials are described by how they are stored.</p>'
                       + "".join(doc_parts)) if doc_parts else ""
    cis_parts = []
    for d in cis_devices(result):
        c, sm = d.cis, d.cis["summary"]
        score = lambda k: f"{sm[k]['score']}%" if sm.get(k, {}).get("score") is not None else "n/a"
        rows = "".join(f'<tr><td><code>{e(r["id"])}</code></td><td>{e(r.get("title") or "")}</td><td class="num">{r["level"]}</td>'
                       f'<td><span class="chip" style="color:{CIS_COLOURS.get(r["status"], "#555")};border-color:currentColor">{e(CIS_STATUS.get(r["status"], r["status"]))}</span></td>'
                       f'<td><small>{e(r["reason"])}{(" (line " + ", ".join(map(str, r["lines"][:3])) + ")") if r.get("lines") else ""}</small></td></tr>' for r in c["results"])
        cis_parts.append(f'<h3>{e(device_name(d))}: {e(c["name"])} v{e(c["version"])}</h3>'
                         f'<div class="kpis"><div><b>{score("level1")}</b><span>level 1 score</span></div><div><b>{score("level2")}</b><span>level 1 + 2 score</span></div>'
                         f'<div><b>{sm["all"]["fail"]}</b><span>fail</span></div><div><b>{sm["all"]["manual"]}</b><span>manual review</span></div></div>'
                         f'<details class="register"><summary>All {len(c["results"])} recommendations</summary><table><thead><tr><th>Recommendation</th><th>Title</th>'
                         f'<th class="num">Level</th><th>Result</th><th>Why</th></tr></thead><tbody>{rows}</tbody></table></details>')
    cis_html = ('<h2 class="page" id="cis">CIS Benchmark compliance</h2><p>Each device is evaluated against the CIS Benchmark for its platform and software '
                'release. The score is passed ÷ (passed + failed) automated recommendations; manual-review and not-applicable items are excluded. '
                'Titles appear only when the benchmark PDF has been imported.</p>' + "".join(cis_parts)
                + f'<p><small>{e(cis_attribution())}</small></p>') if cis_parts else ""
    guide_rows = "".join(f"<tr><td>{_sev_badge(s)}</td><td>{e(text)}</td><td class=num>{factor:.2f}</td></tr>" for s, text, factor in m["severity_guide"])
    method = f"""
<h2 id="method">Method and limitations</h2>
<p>NetAudit Pro parsed each configuration backup offline. No device was contacted and nothing was changed. Checks evaluate configuration context: every VTY range, interface, routing process and access list is assessed on its own, defaults hidden by the running configuration are modelled, and access lists are analysed as traffic filters only where they are applied to interfaces.</p>
<div class="callout"><p>Findings are configuration evidence, not proof of exploitability. Validate them against the exact hardware, software release and network design. Framework references are indicative crosswalks, not compliance claims. Vulnerability matches depend on the intelligence bundle in use and on the version string in the configuration. DISA STIG checklists are exported separately from the dashboard.</p></div>
<h3>What was checked</h3>
<p>Every rule for each device's platform recorded an explicit result: {e(', '.join(f"{v} {k.lower().replace('_', ' ')}" for k, v in (result.rule_outcomes or {}).items() if v))}.{' Rules that could not complete or were not assessed:' if limits else ' No rule failed to complete.'}</p>
{('<ul>' + ''.join(f"<li><code>{e(r['rule_id'])}</code> on {e(device_name(d))}: {e(r['reason'])}</li>" for d, r in limits[:60]) + '</ul>') if limits else ''}
<p><small>Engine {e(result.engine_version or 'v1')}{', intelligence bundle ' + e(result.intel_bundle.get('bundle_version', '')) if result.intel_bundle else ''}.</small></p>
<p>Risk score: 100 × (1 − ∏(1 − f)) over open findings, with f = 0.40 critical, 0.20 high, 0.07 medium and 0.02 low. The rating is the most severe open finding.</p>
<h3>Severity classification</h3>
<table><thead><tr><th>Severity</th><th>Meaning</th><th class="num">Score factor</th></tr></thead><tbody>{guide_rows}</tbody></table>"""

    index_rows = "".join(
        f'<tr><td><a href="#{_anchor(f)}"><code>{e(f.finding_id)}</code></a></td><td><code>{e(f.rule_id)}</code></td><td>{e(f.title)}</td>'
        f"<td>{_sev_badge(f.severity)}</td><td>{e(device_name(d))}</td><td>{e(f.status)}</td></tr>" for d, f in pairs)
    index = f"""
<h2 class="page" id="index">Appendix: findings index</h2>
<table><thead><tr><th>Finding ID</th><th>Rule</th><th>Title</th><th>Severity</th><th>Device</th><th>Status</th></tr></thead><tbody>{index_rows}</tbody></table>
<p><small>Generated by NetAudit Pro {e(m['version'])}.</small></p>"""

    toc = [("cover", "Overview"), ("summary", "Executive summary"), ("domains", "Findings by domain"),
           ("devices", "Devices in scope"), ("vulns", "Software vulnerabilities"), ("findings", "Detailed findings"), ("coverage", "Control coverage"), ("configuration", "Configuration documentation"), ("cis", "CIS Benchmark"),
           ("method", "Method and limitations"), ("index", "Findings index")]
    side = f"""
<nav class="side" aria-label="Report contents">
  <p class="brand">NetAudit Pro report</p>
  <ol>{''.join(f'<li><a href="#{a}">{e(t)}</a></li>' for a, t in toc)}</ol>
  <div class="filters">
    <h3>Filter findings</h3>
    {''.join(f'<label><input type="checkbox" name="sev" value="{s}" checked>{_sev_badge(s)}<span style="margin-left:auto;color:#6c7682">{counts[s]}</span></label>' for s in SEVERITIES)}
    <select id="f-status" aria-label="Status"><option value="">Any status</option><option value="open">Open items only</option>
      {''.join(f'<option>{s}</option>' for s in ["Open", "In Progress", "Accepted Risk", "False Positive", "Closed"])}</select>
    <select id="f-device" aria-label="Device"><option value="">All devices</option>{''.join(f'<option>{e(d)}</option>' for d in devices)}</select>
    <input type="search" id="f-q" placeholder="Search title, rule or section" aria-label="Search findings">
    <p class="count" id="f-count"></p>
    <button class="print" id="print" type="button">Print or save as PDF</button>
  </div>
</nav>"""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security assessment: {e(', '.join(devices[:2]))}</title><style>{CSS}</style></head>
<body><div class="layout">{side}<main class="doc">{cover}{summary}{domains}{devices_html}{vulns_html}{findings}{coverage}{cis_html}{config_doc_html}{method}{index}</main></div>
<script>{JS}</script></body></html>"""
