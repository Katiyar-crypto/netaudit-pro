"""v2.2.0: CIS Benchmark evaluation for the audited platforms."""
from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import cis
from app.assessment import rule_outcomes, run_rules
from app.cis.fortinet import fortios_statements
from app.main import app
from app.parser import parse_config
from app.redaction import redact_config

HERE = Path(__file__).parent
VENDORS = HERE / "fixtures" / "vendors"
REFERENCE = HERE / "fixtures" / "lab_edge_iosxe176.txt"
SAMPLES = HERE.parent.parent / "samples"

EXPECTED = {
    "asa-hardened.txt": "asa9", "asa-insecure.txt": "asa9", "eos-hardened.txt": "eos", "eos-insecure.txt": "eos",
    "junos-hardened.set": "junos", "junos-insecure.conf": "junos", "nxos-hardened.txt": "nxos", "nxos-insecure.txt": "nxos",
    "panos-hardened.set": "panos11", "panos-insecure.xml": "panos10", "fortigate-hardened.conf": "fgt74",
}


def _evaluate(path: Path, name: str | None = None) -> tuple[dict, str]:
    raw = path.read_text()
    cfg = parse_config(raw, name or path.name)
    run = run_rules(cfg)
    return cis.evaluate_device(cfg, rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True)), raw


def _by_id(res: dict) -> dict:
    return {r["id"]: r for r in res["results"]}


# --------------------------------------------------------------------------- catalogue
def test_every_recommendation_has_a_check():
    reg = cis.registry()
    assert set(reg) == {"iosxe17", "iosxe16", "asa9", "nxos", "junos", "panos11", "panos10", "eos", "fgt74", "fgt70"}
    for key, b in reg.items():
        ids = [r[0] for r in b.recommendations]
        assert len(ids) == len(set(ids)), key
        assert set(ids) == set(b.checks), key
        assert all(r[1] in (1, 2) and r[2] in ("A", "M") for r in b.recommendations), key


def test_shipped_data_holds_no_recommendation_text():
    for f in (Path(cis.__file__).parent / "data").glob("*.json"):
        d = json.loads(f.read_text())
        for rec in d.get("recommendations", []):
            assert len(rec) == 3 and all(len(str(x)) < 16 for x in rec), f.name


# --------------------------------------------------------------------------- evaluation
@pytest.mark.parametrize("name,key", sorted(EXPECTED.items()))
def test_fixture_selects_benchmark_and_completes(name, key):
    res, _ = _evaluate(VENDORS / name)
    assert res and res["benchmark"] == key
    statuses = {r["status"] for r in res["results"]}
    assert statuses <= {"PASS", "FAIL", "NOT_APPLICABLE", "MANUAL"}
    assert not [r["id"] for r in res["results"] if "could not complete" in r["reason"]]
    assert len(res["results"]) == len(cis.registry()[key].recommendations)
    s = res["summary"]
    assert s["all"]["total"] == len(res["results"])
    assert s["level1"]["total"] <= s["level2"]["total"]


@pytest.mark.parametrize("vendor", ["asa", "eos", "nxos", "junos", "panos"])
def test_hardened_scores_higher_than_insecure(vendor):
    files = sorted(VENDORS.glob(f"{vendor}-*"))
    scores = {f.stem.split("-")[1]: _evaluate(f)[0]["summary"]["level1"]["score"] for f in files}
    assert scores["hardened"] > scores["insecure"], scores


def test_reference_iosxe_router():
    res, _ = _evaluate(REFERENCE)
    r = _by_id(res)
    assert res["benchmark"] == "iosxe17"
    assert r["1.1.1"]["status"] == "FAIL"                         # no aaa new-model on the lab router
    assert r["1.2.5"]["status"] == "PASS" and r["1.2.5"]["lines"]  # vty access-class present, with evidence lines
    assert r["1.3.1"]["status"] == "FAIL"
    assert 30 <= res["summary"]["level1"]["score"] <= 70


def test_iosxe16_selected_for_16x_and_uses_its_numbering():
    raw = REFERENCE.read_text().replace("version 17.6", "version 16.12").replace("17.06.06a", "16.12.05")
    cfg = parse_config(raw, "r16.txt")
    run = run_rules(cfg)
    res = cis.evaluate_device(cfg, rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True))
    assert res["benchmark"] == "iosxe16"
    assert len(res["results"]) == 85


def test_classic_ios_has_no_benchmark():
    res, _ = _evaluate(SAMPLES / "cisco-ios-sample.cfg")
    assert res == {} or not res


def test_fortigate_hardened_checks():
    r = _by_id(_evaluate(VENDORS / "fortigate-hardened.conf")[0])
    for rid in ("1.2", "1.3", "2.1.1", "2.1.2", "2.1.7", "2.1.8", "2.1.10", "2.2.1", "2.2.2", "2.3.1", "2.3.3", "2.4.1", "2.4.2", "2.4.4",
                "2.4.7", "2.5.1", "2.5.2", "2.5.3", "2.5.4", "3.2", "3.3", "3.4", "4.1.1", "4.1.2", "4.2.2", "4.3.3", "7.3.2"):
        assert r[rid]["status"] == "PASS", (rid, r[rid]["reason"])
    assert r["6.1.1"]["status"] == "NOT_APPLICABLE"


def test_fortigate_sample_fails_the_obvious():
    res, _ = _evaluate(SAMPLES / "fortigate-sample.conf")
    r = _by_id(res)
    assert res["benchmark"] == "fgt74"
    for rid in ("2.3.1", "2.4.5", "3.2"):
        assert r[rid]["status"] == "FAIL", (rid, r[rid]["reason"])


def test_fortigate_70_uses_its_own_numbering():
    raw = (VENDORS / "fortigate-hardened.conf").read_text().replace("-7.4.4-", "-7.0.15-")
    cfg = parse_config(raw, "fgt70.conf")
    res = cis.evaluate_device(cfg, [])
    assert res["benchmark"] == "fgt70"
    assert _by_id(res)["2.4.1"]["status"] == "MANUAL"


def test_fortios_flattener_strips_vdom_wrappers():
    st = dict(fortios_statements((VENDORS / "fortigate-hardened.conf").read_text()))
    assert "system global: set admintimeout 5" in st
    assert "firewall policy [2]: set action accept" in st
    assert "system admin [netadmin]: set trusthost1 10.99.0.0 255.255.255.0" in st
    assert not any(t.startswith(("vdom", "global", "[root]")) for t in st)


# --------------------------------------------------------------------------- secrecy
SECRET = re.compile(r"(ENC\s+(?!<)\S{12,}|\$\d\$\S+|SH2\S+|secret\s+\d\s+(?!<)\S{8,}|password\s+\d\s+(?!<)\S{8,}|key\s+7\s+(?!<)\S+)", re.I)


@pytest.mark.parametrize("path", sorted(VENDORS.glob("*")) + [REFERENCE, SAMPLES / "fortigate-sample.conf"], ids=lambda p: p.name)
def test_no_secret_in_cis_results(path):
    res, raw = _evaluate(path)
    if not res:
        return
    removed, redacted = set(), redact_config(raw)
    kept = {w.strip('"\'') for line in redacted for w in line.split()}
    for a, b in zip(raw.replace("\r\n", "\n").split("\n"), redacted):
        if a != b:
            removed |= {w.strip('"\'') for w in a.split() if len(w) >= 6} - kept
    words = set(re.findall(r"[^\s\"',:;()]+", json.dumps(res)))
    leaked = sorted(w for w in removed if w in words)
    assert not leaked, leaked
    assert not SECRET.search(" ".join(r["reason"] + " " + " ".join(r["evidence"]) for r in res["results"]))


def test_eos_ntp_key_is_redacted():
    """Regression: EOS 'ntp authentication-key <id> <alg> 7 <key>' left the key visible before v2.2.0."""
    from app.redaction import redact_line
    assert "abcdef" not in redact_line("ntp authentication-key 1 sha1 7 abcdef")
    assert redact_line("set system ntp authentication-key 1 type sha256 value \"$9$x\"").endswith("type sha256 value <REDACTED>")
    assert redact_line("ntp authentication-key 1 md5 060506324F41 7") == "ntp authentication-key 1 md5 <REDACTED> 7"


# --------------------------------------------------------------------------- PDF titles
def _synthetic_pdf(key: str, version: str | None = None) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    b = cis.registry()[key]
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.drawString(72, 800, b.name)
    c.drawString(72, 780, f"v{version or b.version} - 01-01-2026")
    c.showPage()
    y = 800
    for rid, _, a in b.recommendations:
        if y < 100:
            c.showPage()
            y = 800
        c.drawString(72, y, f"{rid} Synthetic title {rid} ({'Automated' if a == 'A' else 'Manual'})")
        c.drawString(72, y - 16, "Profile Applicability:")
        y -= 48
    c.save()
    return buf.getvalue()


def test_titles_from_synthetic_pdf():
    key, version, titles = cis.titles_from_pdf(_synthetic_pdf("eos"))
    assert key == "eos" and version == cis.registry()["eos"].version
    first = cis.registry()["eos"].recommendations[0][0]
    assert titles[first] == f"Synthetic title {first}"


def test_titles_rejects_other_release():
    key, version, _ = cis.titles_from_pdf(_synthetic_pdf("eos", "9.9.9"))
    assert key is None and version == "9.9.9"


@pytest.mark.skipif(not Path("/tmp/cis/src/Benchmarks").exists(), reason="licensed CIS PDFs are not shipped")
def test_titles_from_real_pdfs():
    for pdf in Path("/tmp/cis/src/Benchmarks").glob("*.pdf"):
        key, version, titles = cis.titles_from_pdf(pdf.read_bytes())
        if key:
            assert set(titles) == {r[0] for r in cis.registry()[key].recommendations}


# --------------------------------------------------------------------------- API and reports
def test_api_flow(tmp_path):
    c = TestClient(app)
    listing = c.get("/api/cis").json()
    assert len(listing["benchmarks"]) == 10 and "Center for Internet Security" in listing["attribution"]
    assert c.post("/api/cis/import", files={"file": ("x.pdf", b"not a pdf")}).status_code == 422
    r = c.post("/api/cis/import", files={"file": ("eos.pdf", _synthetic_pdf("eos"))})
    assert r.status_code == 200 and r.json()["titles"] == 33
    assert next(b for b in c.get("/api/cis").json()["benchmarks"] if b["key"] == "eos")["titles_imported"]
    a = c.post("/api/audits", files=[("files", ("eos.txt", (VENDORS / "eos-hardened.txt").read_bytes())),
                                     ("files", ("ios.cfg", (SAMPLES / "cisco-ios-sample.cfg").read_bytes()))]).json()
    aid = a["audit_id"]
    devs = c.get(f"/api/audits/{aid}/cis").json()["devices"]
    assert [d["benchmark"] for d in devs] == ["eos"]
    assert devs[0]["results"][0]["title"].startswith("Synthetic title")
    csv_text = c.get(f"/api/audits/{aid}/cis.csv").text
    assert "Synthetic title 1.1.1.1" in csv_text and csv_text.count("\n") == 34
    assert "CIS Benchmark compliance" in c.get(f"/api/audits/{aid}/report").text
    assert c.get(f"/api/audits/{aid}/pdf").status_code == 200
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(c.get(f"/api/audits/{aid}/xlsx").content))
    assert wb["CIS Benchmark"].max_row == 34
