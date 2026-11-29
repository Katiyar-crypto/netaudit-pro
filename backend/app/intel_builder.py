"""Build signed NetAudit vulnerability-intelligence bundles on a machine with internet access.

    python -m app.intel_builder keygen --out keys/
    python -m app.intel_builder build --key keys/netaudit-intel-private.pem --out bundle.zip \
        --nvd-cpe cpe:2.3:o:cisco:ios_xe --nvd-cpe cpe:2.3:o:fortinet:fortios [--nvd-api-key KEY] [--kev] \
        [--cisco-client-id ID --cisco-client-secret SECRET --cisco-versions versions.txt]
    python -m app.intel_builder build --key keys/netaudit-intel-private.pem --out bundle.zip \
        --nvd-feed CVE-all.json.xz --kev-file known_exploited_vulnerabilities.json
    python -m app.intel_builder sign --key keys/netaudit-intel-private.pem --records curated.jsonl --out bundle.zip

Sources:
  * NVD CVE API 2.0 (virtualMatchString per CPE prefix), or an offline NVD feed file (--nvd-feed): the
    Fraunhofer FKIE nvd-json-data-feeds release (CVE-all.json.xz or a CVE-<year>.json.xz), which carries
    NVD's records plus the vendor (CNA) affected-version data. Exact versions come from CPE criteria and the
    vendor's version lists; ranges from versionStart*/versionEnd* for every family except classic IOS,
    whose trains cannot be ordered. ASA and NX-OS range hits are reported as potentially affected only.
    Older Nexus CVEs listed under nexus_<model>_firmware products are mapped to NX-OS.
    Feature prerequisites are inferred from the opening "A vulnerability in the <feature> ..." sentence of
    the description, for the features NetAudit can evaluate (web UI, SNMP, IKEv1/IKEv2, SSH, BGP, OSPF, SSL-VPN),
    and from the first sentence for PAN-OS GlobalProtect and Junos J-Web.
  * CISA KEV catalog: marks known-exploited CVEs.
  * Cisco PSIRT openVuln API (Software Checker): advisories for each exact version listed in --cisco-versions.

The builder never stores API keys or client secrets in the bundle. Requests are paced to NVD's published limits
(5 requests per 30 s without a key, 50 with a key). Network access happens only here, never during audits.
"""
from __future__ import annotations

import argparse
import json
import lzma
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .intel import EXACT_FAMILIES, BundleError, generate_keypair, normalise, sign_bundle, validate_record

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_FEED_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz"
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CISCO_TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
CISCO_API = "https://apix.cisco.com/security/advisories/v2"
CPE_FAMILY = {"cisco:ios_xe": "ios-xe", "cisco:ios": "ios", "cisco:adaptive_security_appliance_software": "asa",
              "cisco:nx-os": "nx-os", "fortinet:fortios": "fortios", "juniper:junos": "junos",
              "paloaltonetworks:pan-os": "pan-os", "arista:eos": "eos"}
# Older Nexus CVEs name the NX-OS release under a per-model firmware product (nexus_7000_firmware, nexus_5000_firmware...).
NEXUS_FIRMWARE = re.compile(r"^cpe:2\.3:o:cisco:nexus_[0-9a-z]+_firmware:")
CISCO_OSTYPE = {"ios": "ios", "ios-xe": "iosxe", "asa": "asa", "nx-os": "nxos"}
USER_AGENT = "NetAuditPro-intel-builder/2.0"


def _get(url: str, headers: dict | None = None, data: bytes | None = None, timeout: int = 60) -> dict:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https endpoints
        return json.loads(resp.read().decode("utf-8"))


# --------------------------------------------------------------------------- NVD
def nvd_records(cpe_prefix: str, api_key: str | None = None, fetch=_get, sleep=time.sleep) -> list[dict]:
    family = next((f for k, f in CPE_FAMILY.items() if f":{k}" in cpe_prefix), None)
    if not family:
        raise BundleError(f"Unsupported CPE prefix {cpe_prefix}. Supported: " + ", ".join(CPE_FAMILY))
    pause = 0.7 if api_key else 6.5
    headers = {"apiKey": api_key} if api_key else {}
    out, start = [], 0
    while True:
        query = urllib.parse.urlencode({"virtualMatchString": cpe_prefix, "startIndex": start, "resultsPerPage": 2000})
        page = fetch(f"{NVD_URL}?{query}", headers)
        for item in page.get("vulnerabilities", []):
            rec = _nvd_item(item.get("cve", {}), cpe_prefix, family)
            if rec:
                out.append(rec)
        start += page.get("resultsPerPage", 0) or 2000
        if start >= page.get("totalResults", 0):
            return out
        sleep(pause)


def _nvd_item(cve: dict, cpe_prefix: str, family: str) -> dict | None:
    return record_from_cve(cve, {family})


def _cpe_fields(cpe: str) -> list[str]:
    """Split a CPE 2.3 string on unescaped colons."""
    return re.split(r"(?<!\\):", cpe)


def _cpe_unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def _cna_family(vendor: str, product: str) -> str | None:
    v, p = vendor.lower(), product.lower()
    if v.startswith("cisco"):
        if "sd-wan" in p or "sd wan" in p:
            return None
        if "ios xe" in p:
            return "ios-xe"
        if re.fullmatch(r"(cisco )?ios( software)?", p):
            return "ios"
        if "adaptive security appliance" in p:
            return "asa"
        if re.fullmatch(r"(cisco )?nx-os( system)?( software)?", p):
            return "nx-os"
    if v.startswith("fortinet") and re.fullmatch(r"(fortinet )?fortios", p):
        return "fortios"
    if v.startswith("juniper") and re.fullmatch(r"(juniper networks )?junos( os)?", p):
        return "junos"
    if v.startswith("palo alto") and re.fullmatch(r"(palo alto networks )?pan-os", p):
        return "pan-os"
    if v.startswith("arista") and re.fullmatch(r"(arista networks )?eos", p):
        return "eos"
    return None


def _range(start=None, start_inc=True, end=None, end_inc=False) -> dict:
    rg = {}
    if start:
        rg.update(start=start, start_inclusive=start_inc)
    if end:
        rg.update(end=end, end_inclusive=end_inc)
    return rg


PREREQ_HINTS = [
    (r"\bweb (?:ui|user interface|server|management)|\bhttp server|\bweb-based (?:ui|management)", "cisco.web_ui_enabled", "cisco"),
    (r"\bsnmp\b|simple network management protocol", "cisco.snmp_enabled", "cisco"),
    (r"\bikev2\b|internet key exchange version 2", "cisco.ikev2_configured", "cisco"),
    (r"\bikev1\b|internet key exchange version 1", "cisco.ikev1_configured", "cisco"),
    (r"\bssh\b|secure shell", "cisco.ssh_enabled", "cisco"),
    (r"\bbgp\b|border gateway protocol", "cisco.bgp_configured", "cisco"),
    (r"\bospf", "cisco.ospf_configured", "cisco"),
    (r"\bssl-?vpn\b", "fortios.sslvpn_enabled", "fortios"),
]


def infer_prerequisites(description: str, families: set[str]) -> list[str]:
    """Feature prerequisites from the opening 'A vulnerability in the <feature> of|for ...' phrase only."""
    first = re.split(r"(?<=[.!?])\s", description.strip(), maxsplit=1)[0].lower()
    if families & {"pan-os"} and "globalprotect" in first:
        return ["panos.globalprotect_enabled"]
    if families & {"junos"} and "j-web" in first:
        return ["junos.jweb_enabled"]
    if not families <= {"ios", "ios-xe", "asa", "nx-os", "fortios"}:
        return []
    m = re.match(r"\s*(?:a|multiple) vulnerabilit(?:y|ies) in (?:the )?(.{3,160}?)\s+(?:of|for|in|that|could)\s+(?:cisco|fortinet|fortios)", description, re.I)
    if not m:
        return []
    phrase = m.group(1).lower()
    vendor = "fortios" if families == {"fortios"} else "cisco"
    return [pid for pat, pid, v in PREREQ_HINTS if v == vendor and re.search(pat, phrase)][:1]


def record_from_cve(cve: dict, families: set[str]) -> dict | None:
    """One bundle record per CVE, from NVD CPE criteria and, where present, the vendor's (CNA) version data."""
    entries: dict[str, dict] = {}

    def entry(fam):
        return entries.setdefault(fam, {"os_family": fam, "versions": set(), "ranges": []})

    prefixes = {f"cpe:2.3:{part}:{k}:": fam for k, fam in CPE_FAMILY.items() if fam in families for part in ("o", "a")}
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                fam = next((f for pre, f in prefixes.items() if crit.startswith(pre)), None)
                if not fam and "nx-os" in families and NEXUS_FIRMWARE.match(crit):
                    fam = "nx-os"
                if not m.get("vulnerable") or not fam:
                    continue
                fields = _cpe_fields(crit)
                version = _cpe_unescape(fields[5]) if len(fields) > 5 else "*"
                update = _cpe_unescape(fields[6]) if len(fields) > 6 else "*"
                if fam in ("junos", "pan-os") and version not in ("*", "-") and update not in ("*", "-", ""):
                    version = f"{version}{update}" if fam == "junos" else f"{version}-{update}"
                if version not in ("*", "-"):
                    entry(fam)["versions"].add(normalise(fam, version) or version)
                elif fam != "ios":              # classic IOS: exact versions only (NVD ranges ignore IOS trains)
                    rg = {}
                    if m.get("versionStartIncluding") or m.get("versionStartExcluding"):     # bounds use CPE escaping: 6.2\(2a\)
                        rg.update(start=_cpe_unescape(m.get("versionStartIncluding") or m["versionStartExcluding"]),
                                  start_inclusive=bool(m.get("versionStartIncluding")))
                    if m.get("versionEndIncluding") or m.get("versionEndExcluding"):
                        rg.update(end=_cpe_unescape(m.get("versionEndIncluding") or m["versionEndExcluding"]),
                                  end_inclusive=bool(m.get("versionEndIncluding")))
                    if rg and rg not in entry(fam)["ranges"]:
                        entry(fam)["ranges"].append(rg)
    for block in cve.get("affected", []):
        for a in block.get("affectedData", []):
            fam = _cna_family(str(a.get("vendor", "")), str(a.get("product", "")))
            if fam not in families:
                continue
            for v in a.get("versions", []):
                ver = str(v.get("version", "")).strip()
                if v.get("status") != "affected" or ver.lower() in ("", "n/a", "*", "unspecified"):
                    continue
                upper = v.get("lessThanOrEqual") or v.get("lessThan")
                if upper and fam != "ios":
                    rg = _range(None if ver in ("0", "0.0.0") else ver, True, upper, bool(v.get("lessThanOrEqual")))
                    if rg not in entry(fam)["ranges"]:
                        entry(fam)["ranges"].append(rg)
                elif not upper:
                    entry(fam)["versions"].add(normalise(fam, ver) or ver)
    affected = [{"os_family": e["os_family"], "versions": sorted(e["versions"]), "ranges": e["ranges"]}
                for e in entries.values() if e["versions"] or e["ranges"]]
    if not affected:
        return None
    metrics = cve.get("metrics", {})
    cvss = next((metrics[k][0]["cvssData"] for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40") if metrics.get(k)), {})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    refs = [str(r.get("url", "")) for r in cve.get("references", [])]
    advisories = sorted({m.group(0) for u in refs for m in [re.search(r"cisco-sa-[A-Za-z0-9_-]+", u)] if m}
                        | {m.group(0).upper() for u in refs for m in [re.search(r"fg-ir-\d{2}-\d{3,}", u, re.I)] if m})
    return {"id": cve["id"], "source": "nvd", "title": desc[:160], "summary": desc, "published": cve.get("published", ""),
            "cvss_score": cvss.get("baseScore"), "cvss_vector": cvss.get("vectorString", ""),
            "severity": cvss.get("baseSeverity", ""), "cves": [cve["id"]], "advisory_ids": advisories,
            "references": [u for u in refs if u.startswith("https://")][:10], "affected": affected,
            "prerequisites": infer_prerequisites(desc, {a["os_family"] for a in affected})}


def feed_items(path: str, chunk: int = 1 << 20):
    """Stream CVE objects from an FKIE nvd-json-data-feeds file (.json or .json.xz) without loading it whole."""
    opener = lzma.open if str(path).endswith(".xz") else open
    decoder = json.JSONDecoder()
    with opener(path, "rt", encoding="utf-8") as fh:
        buf = ""
        while '"cve_items"' not in buf:
            more = fh.read(chunk)
            if not more:
                raise BundleError(f"{path} is not an nvd-json-data-feeds file (no cve_items)")
            buf += more
        buf = buf[buf.index("[", buf.index('"cve_items"')) + 1:]
        while True:
            buf = buf.lstrip(" \r\n\t,")
            if buf.startswith("]"):
                return
            try:
                obj, end = decoder.raw_decode(buf)
            except json.JSONDecodeError:
                more = fh.read(chunk)
                if not more:
                    return
                buf += more
                continue
            yield obj
            buf = buf[end:]


def feed_records(path: str, families: set[str]) -> tuple[list[dict], int]:
    needles = tuple(f"cpe:2.3:o:{k}:" for k, f in CPE_FAMILY.items() if f in families) + (("cpe:2.3:o:cisco:nexus_",) if "nx-os" in families else ())
    out, seen = [], 0
    for cve in feed_items(path):
        seen += 1
        text = json.dumps(cve.get("configurations", [])) if cve.get("configurations") else ""
        if not (any(n in text for n in needles) or any(_cna_family(str(a.get("vendor", "")), str(a.get("product", ""))) in families
                                                      for b in cve.get("affected", []) for a in b.get("affectedData", []))):
            continue
        rec = record_from_cve(cve, families)
        if rec:
            out.append(rec)
    return out, seen


def merge_records(records: list[dict]) -> list[dict]:
    """Combine records with the same id (a CVE fetched for several CPE prefixes, or from several sources)."""
    merged: dict[str, dict] = {}
    for r in records:
        cur = merged.get(r["id"])
        if not cur:
            merged[r["id"]] = r
            continue
        for a in r.get("affected", []):
            same = next((x for x in cur["affected"] if x["os_family"] == a["os_family"]), None)
            if not same:
                cur["affected"].append(a)
                continue
            same["versions"] = sorted(set(same.get("versions", [])) | set(a.get("versions", [])))
            same["ranges"] = same.get("ranges", []) + [rg for rg in a.get("ranges", []) if rg not in same.get("ranges", [])]
        for key in ("advisory_ids", "cves", "prerequisites"):
            cur[key] = sorted(set(cur.get(key) or []) | set(r.get(key) or []))
    return list(merged.values())


# --------------------------------------------------------------------------- CISA KEV
def apply_kev(records: list[dict], kev: dict) -> int:
    known = {v["cveID"]: v.get("dateAdded", "") for v in kev.get("vulnerabilities", [])}
    n = 0
    for r in records:
        for cve in r.get("cves") or [r["id"]]:
            if cve in known:
                r["kev"], r["kev_added"] = True, known[cve]
                n += 1
                break
    return n


# --------------------------------------------------------------------------- EPSS (FIRST Exploit Prediction Scoring System)
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def load_epss(path: str | Path) -> tuple[dict[str, tuple[float, float | None]], dict]:
    """Read EPSS scores from the official daily CSV (gzip or plain, with its '#model_version:...,score_date:...' line)
    or from a mirror CSV that has 'cve' and 'epss' columns (for example github.com/t0sche/cvss-bt).
    Returns {CVE: (probability, percentile)} and metadata. A missing percentile is computed from the file itself."""
    import csv
    import gzip
    import io
    p = Path(path)
    data = p.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    text = data.decode("utf-8", errors="replace")
    meta = {"file": p.name}
    lines = text.splitlines()
    if lines and lines[0].startswith("#"):
        for part in lines[0].lstrip("#").split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                meta[k.strip()] = v.strip()
        lines = lines[1:]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    cols = {c.lower(): c for c in (reader.fieldnames or [])}
    if "cve" not in cols or "epss" not in cols:
        raise SystemExit(f"{p.name}: expected 'cve' and 'epss' columns, found {reader.fieldnames}")
    pc = cols.get("percentile")
    scores: dict[str, tuple[float, float | None]] = {}
    for row in reader:
        cve, raw = (row.get(cols["cve"]) or "").strip().upper(), (row.get(cols["epss"]) or "").strip()
        if not cve.startswith("CVE-") or not raw:
            continue
        try:
            val = float(raw)
            pct = float(row[pc]) if pc and row.get(pc) else None
        except ValueError:
            continue
        if 0.0 <= val <= 1.0:
            scores[cve] = (val, pct)
    if scores and pc is None:
        ordered = sorted(v for v, _ in scores.values())
        import bisect
        n = len(ordered)
        scores = {c: (v, bisect.bisect_right(ordered, v) / n) for c, (v, _) in scores.items()}
        meta["percentile"] = "computed from this file"
    meta["cves"] = len(scores)
    return scores, meta


def apply_epss(records: list[dict], scores: dict[str, tuple[float, float | None]]) -> int:
    """Set each record's EPSS to the highest score among its CVEs. Returns the number of records scored."""
    n = 0
    for r in records:
        best = max((scores[c] for c in (r.get("cves") or [r["id"]]) if c in scores), default=None, key=lambda x: x[0])
        if best:
            r["epss"], r["epss_percentile"] = round(best[0], 5), (round(best[1], 5) if best[1] is not None else None)
            n += 1
    return n


# --------------------------------------------------------------------------- public exploit signals (cvss-bt CSV)
EXPLOIT_COLUMNS = {"exploitdb": "exploit-db", "metasploit": "metasploit", "nuclei": "nuclei", "poc_github": "poc-github"}


def load_exploit_signals(path: str | Path) -> tuple[dict[str, dict], dict]:
    """Read per-CVE exploitation evidence from a CSV with boolean columns vulncheck_kev, exploitdb, metasploit, nuclei
    and poc_github (the layout of github.com/t0sche/cvss-bt). Returns {CVE: {"vulncheck_kev": bool, "exploits": [...]}}."""
    import csv
    import gzip
    import io
    p = Path(path)
    data = p.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    reader = csv.DictReader(io.StringIO(data.decode("utf-8", errors="replace")))
    cols = {c.lower(): c for c in (reader.fieldnames or [])}
    if "cve" not in cols or not ({"vulncheck_kev"} | set(EXPLOIT_COLUMNS)) & set(cols):
        raise SystemExit(f"{p.name}: expected a 'cve' column and at least one of vulncheck_kev, {', '.join(EXPLOIT_COLUMNS)}")
    yes = lambda row, c: c in cols and str(row.get(cols[c], "")).strip().lower() in ("true", "1", "yes")
    out = {}
    for row in reader:
        cve = (row.get(cols["cve"]) or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        sig = {"vulncheck_kev": yes(row, "vulncheck_kev"), "exploits": [name for c, name in EXPLOIT_COLUMNS.items() if yes(row, c)]}
        if sig["vulncheck_kev"] or sig["exploits"]:
            out[cve] = sig
    return out, {"file": p.name, "cves_with_signals": len(out)}


def apply_exploit_signals(records: list[dict], signals: dict[str, dict]) -> int:
    n = 0
    for r in records:
        hits = [signals[c] for c in (r.get("cves") or [r["id"]]) if c in signals]
        if hits:
            r["vulncheck_kev"] = any(h["vulncheck_kev"] for h in hits)
            r["exploits"] = sorted({e for h in hits for e in h["exploits"]})
            n += 1
    return n


# --------------------------------------------------------------------------- software lifecycle (endoflife.date)
EOL_PRODUCTS = {"cisco-ios-xe": "ios-xe", "fortios": "fortios", "pan-os": "pan-os"}
EOL_RAW = "https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/products/{slug}.md"


def _yaml_scalar(v: str):
    v = v.split(" #")[0].strip()
    if v in ("true", "false"):
        return v == "true"
    return v.strip('"').strip("'")


def parse_eol_product(text: str) -> list[dict]:
    """The 'releases:' list from an endoflife.date product file (YAML front matter). Only flat keys are read."""
    out, cur, inside = [], None, False
    for line in text.splitlines():
        if line.startswith("releases:"):
            inside = True
            continue
        if not inside:
            continue
        if line.startswith("---") or (line and not line.startswith(" ")):
            break
        m = re.match(r"^\s*-\s+releaseCycle:\s*(.+)$", line)
        if m:
            cur = {"cycle": str(_yaml_scalar(m.group(1)))}
            out.append(cur)
            continue
        m = re.match(r"^\s+([A-Za-z]+):\s*(.*)$", line)
        if m and cur is not None and m.group(2):
            cur[m.group(1)] = _yaml_scalar(m.group(2))
    return out


def lifecycle_from_products(texts: dict[str, str]) -> dict:
    """{family: [{cycle, release_date, maintenance_end, security_end, lts, official, link}]} from product files."""
    families = {}
    for slug, text in texts.items():
        fam = EOL_PRODUCTS.get(slug)
        if not fam:
            continue
        rows = []
        for r in parse_eol_product(text):
            link = str(r.get("link", "") or "")
            date = lambda k: r.get(k) if isinstance(r.get(k), str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", r.get(k)) else (bool(r.get(k)) if isinstance(r.get(k), bool) else None)
            bulletin = link if link.startswith("https://") and "eol" in link.lower() else ""      # an end-of-life notice, not release notes
            rows.append({"cycle": r["cycle"], "release_date": date("releaseDate"), "maintenance_end": date("eoas"), "security_end": date("eol"),
                         "lts": bool(r.get("lts")), "link": bulletin,
                         # IOS XE dates without a Cisco end-of-life bulletin are endoflife.date projections
                         "official": fam != "ios-xe" or "eol" in link.lower()})
        families[fam] = rows
    return families


# --------------------------------------------------------------------------- Cisco openVuln
def cisco_records(client_id: str, client_secret: str, versions: dict[str, list[str]], fetch=_get,
                  token_url: str = CISCO_TOKEN_URL) -> list[dict]:
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client_id,
                                   "client_secret": client_secret}).encode()
    token = fetch(token_url, {"Content-Type": "application/x-www-form-urlencoded"}, body)["access_token"]
    merged: dict[str, dict] = {}
    for family, vlist in versions.items():
        for version in vlist:
            url = f"{CISCO_API}/OSType/{CISCO_OSTYPE[family]}?version={urllib.parse.quote(version)}"
            try:
                page = fetch(url, {"Authorization": f"Bearer {token}", "Accept": "application/json"})
            except Exception as exc:  # noqa: BLE001
                print(f"  warning: {family} {version}: {exc}", file=sys.stderr)
                continue
            for adv in page.get("advisories", []):
                rid = adv.get("advisoryId")
                if not rid:
                    continue
                rec = merged.setdefault(rid, {
                    "id": rid, "source": "cisco-openvuln", "title": adv.get("advisoryTitle", ""), "summary": _strip_html(adv.get("summary", "")),
                    "published": adv.get("firstPublished", ""), "cvss_score": _float(adv.get("cvssBaseScore")),
                    "severity": adv.get("sir", ""), "cves": [c for c in adv.get("cves", []) if c and c != "NA"],
                    "advisory_ids": [rid], "references": [adv["publicationUrl"]] if str(adv.get("publicationUrl", "")).startswith("https://") else [],
                    "affected": [], "fixed": {}})
                entry = next((a for a in rec["affected"] if a["os_family"] == family), None)
                if not entry:
                    entry = {"os_family": family, "versions": []}
                    rec["affected"].append(entry)
                if version not in entry["versions"]:
                    entry["versions"].append(version)
                fixed = [f for f in adv.get("firstFixed", []) if f and f != "NA"]
                if fixed:
                    rec["fixed"][family] = sorted(set(rec["fixed"].get(family, []) + fixed))
    return list(merged.values())


def _strip_html(text: str) -> str:
    import re
    return re.sub(r"<[^>]+>", " ", text or "").strip()[:2000]


def _float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- bundle
def make_bundle(records: list[dict], private_pem: str, sources: list[dict], version: str | None = None,
                lifecycle: dict | None = None) -> bytes:
    clean = [validate_record(r) for r in records]
    body = "\n".join(json.dumps(r, sort_keys=True) for r in clean).encode()
    now = datetime.now(timezone.utc)
    manifest = {"bundle_version": version or now.strftime("%Y.%m.%d.%H%M"), "created_at": now.isoformat(),
                "builder": USER_AGENT, "records": len(clean), "sources": sources}
    if lifecycle:
        manifest["lifecycle"] = lifecycle
    return sign_bundle(private_pem, manifest, {"data/vulnerabilities.jsonl": body})


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.intel_builder", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create an Ed25519 signing key pair")
    k.add_argument("--out", default="keys")
    b = sub.add_parser("build", help="download advisories and build a signed bundle")
    b.add_argument("--key", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--nvd-cpe", action="append", default=[])
    b.add_argument("--nvd-api-key")
    b.add_argument("--nvd-feed", action="append", default=[],
                   help="offline NVD feed from github.com/fkie-cad/nvd-json-data-feeds releases (CVE-all.json.xz)")
    b.add_argument("--family", action="append", default=[], choices=sorted(set(CPE_FAMILY.values())),
                   help="with --nvd-feed: OS families to include (default: all supported)")
    b.add_argument("--kev", action="store_true", help="download the CISA KEV catalog")
    b.add_argument("--kev-file", help="CISA KEV catalog JSON already downloaded (cisa.gov or github.com/cisagov/kev-data)")
    b.add_argument("--epss", action="store_true", help=f"download today's EPSS scores ({EPSS_URL})")
    b.add_argument("--epss-file", help="EPSS scores already downloaded: the official epss_scores-*.csv.gz, or a CSV with cve and epss columns")
    b.add_argument("--exploit-file", help="CSV of public exploit signals per CVE (vulncheck_kev, exploitdb, metasploit, nuclei, "
                   "poc_github columns), for example cvss-bt.csv from github.com/t0sche/cvss-bt")
    b.add_argument("--eol", action="store_true", help="download software end-of-life dates from endoflife.date (IOS XE, FortiOS, PAN-OS)")
    b.add_argument("--eol-dir", help="folder with endoflife.date product files already downloaded (cisco-ios-xe.md, fortios.md, pan-os.md)")
    b.add_argument("--cisco-client-id")
    b.add_argument("--cisco-client-secret")
    b.add_argument("--cisco-versions", help="file with lines '<family> <version>', e.g. 'ios-xe 17.6.6a'")
    b.add_argument("--cisco-token-url", default=CISCO_TOKEN_URL)
    s = sub.add_parser("sign", help="sign a curated JSON-lines file of records")
    s.add_argument("--key", required=True)
    s.add_argument("--records", required=True)
    s.add_argument("--out", required=True)
    args = p.parse_args(argv)

    if args.cmd == "keygen":
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        pem, public, kid = generate_keypair()
        (out / "netaudit-intel-private.pem").write_text(pem)
        (out / "netaudit-intel-public.txt").write_text(public + "\n")
        print(f"Key ID {kid}\nPublic key (add it in NetAudit under Settings > Vulnerability intelligence):\n{public}\n"
              f"Keep {out / 'netaudit-intel-private.pem'} secret; anyone with it can sign bundles your NetAudit trusts.")
        return 0
    pem = Path(args.key).read_text()
    if args.cmd == "sign":
        records = [json.loads(x) for x in Path(args.records).read_text().splitlines() if x.strip()]
        Path(args.out).write_bytes(make_bundle(records, pem, [{"name": "curated", "file": Path(args.records).name,
                                                               "retrieved_at": datetime.now(timezone.utc).isoformat()}]))
        print(f"Signed {len(records)} records into {args.out}")
        return 0
    records, sources = [], []
    for cpe in args.nvd_cpe:
        print(f"NVD: {cpe} …", file=sys.stderr)
        got = nvd_records(cpe, args.nvd_api_key)
        records += got
        sources.append({"name": "NVD CVE API 2.0", "query": cpe, "records": len(got), "retrieved_at": datetime.now(timezone.utc).isoformat()})
    if args.cisco_client_id and args.cisco_versions:
        versions: dict[str, list[str]] = {}
        for line in Path(args.cisco_versions).read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                fam, ver = line.split()[:2]
                if fam not in CISCO_OSTYPE:
                    raise SystemExit(f"Unknown family {fam}; use one of {', '.join(CISCO_OSTYPE)}")
                versions.setdefault(fam, []).append(ver)
        got = cisco_records(args.cisco_client_id, args.cisco_client_secret or "", versions, token_url=args.cisco_token_url)
        records += got
        sources.append({"name": "Cisco PSIRT openVuln (Software Checker)", "versions": versions, "records": len(got),
                        "retrieved_at": datetime.now(timezone.utc).isoformat()})
    for feed in args.nvd_feed:
        families = set(args.family) or set(CPE_FAMILY.values())
        print(f"NVD feed: {feed} ({', '.join(sorted(families))}) …", file=sys.stderr)
        got, seen = feed_records(feed, families)
        records += got
        sources.append({"name": "NVD feed (fkie-cad/nvd-json-data-feeds)", "file": Path(feed).name, "cves_scanned": seen,
                        "records": len(got), "families": sorted(families), "retrieved_at": datetime.now(timezone.utc).isoformat()})
    records = merge_records(records)
    if args.kev or args.kev_file:
        kev = json.loads(Path(args.kev_file).read_text(encoding="utf-8")) if args.kev_file else _get(KEV_URL)
        n = apply_kev(records, kev)
        sources.append({"name": "CISA KEV", "catalog_version": kev.get("catalogVersion", ""), "matched": n,
                        "file": Path(args.kev_file).name if args.kev_file else KEV_URL, "retrieved_at": datetime.now(timezone.utc).isoformat()})
    if args.epss or args.epss_file:
        src = args.epss_file
        if not src:
            import tempfile
            src = str(Path(tempfile.mkdtemp()) / "epss_scores-current.csv.gz")
            with urllib.request.urlopen(EPSS_URL, timeout=120) as resp:   # noqa: S310 (fixed https URL)
                Path(src).write_bytes(resp.read())
        scores, meta = load_epss(src)
        n = apply_epss(records, scores)
        sources.append({"name": "FIRST EPSS", **meta, "matched": n, "retrieved_at": datetime.now(timezone.utc).isoformat()})
    if args.exploit_file:
        signals, meta = load_exploit_signals(args.exploit_file)
        n = apply_exploit_signals(records, signals)
        sources.append({"name": "Public exploit signals (VulnCheck KEV, Exploit-DB, Metasploit, Nuclei, PoC on GitHub)", **meta, "matched": n,
                        "retrieved_at": datetime.now(timezone.utc).isoformat()})
    lifecycle = None
    if args.eol or args.eol_dir:
        texts = {}
        for slug in EOL_PRODUCTS:
            if args.eol_dir:
                f = Path(args.eol_dir) / f"{slug}.md"
                if f.exists():
                    texts[slug] = f.read_text(encoding="utf-8")
            else:
                with urllib.request.urlopen(EOL_RAW.format(slug=slug), timeout=60) as resp:   # noqa: S310 (fixed https URL)
                    texts[slug] = resp.read().decode("utf-8")
        products = lifecycle_from_products(texts)
        lifecycle = {"source": "endoflife.date (MIT licence)", "retrieved_at": datetime.now(timezone.utc).isoformat(), "products": products}
        sources.append({"name": "endoflife.date software lifecycle", "products": {k: len(v) for k, v in products.items()},
                        "retrieved_at": lifecycle["retrieved_at"]})
    if not records:
        raise SystemExit("No records collected; give --nvd-feed, --nvd-cpe and/or Cisco options.")
    Path(args.out).write_bytes(make_bundle(records, pem, sources, lifecycle=lifecycle))
    by_family = {}
    for r in records:
        for a in r["affected"]:
            by_family[a["os_family"]] = by_family.get(a["os_family"], 0) + 1
    kev_n = sum(1 for r in records if r.get("kev"))
    epss_n = sum(1 for r in records if r.get("epss") is not None)
    print(f"Wrote {args.out} with {len(records)} records ({', '.join(f'{k} {v}' for k, v in sorted(by_family.items()))}; "
          f"{kev_n} known exploited; {epss_n} with an EPSS score).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
