"""Compare NetAudit with a Nipper HTML report for the same configuration.

    python -m app.nipper_compare --nipper nipper-report.html --config device.txt \
        [--bundle netaudit-intel.zip --trusted-key keys/netaudit-intel-public.txt] [--out comparison]

Produces comparison.md (summary and item-by-item) and comparison.csv. Nothing leaves the machine.

* Best-practice findings: Nipper item IDs (TNA-…) are matched to NetAudit checks with the mapping below,
  built from a manual, item-by-item review of both tools on a Cisco IOS XE router.
  Unknown Nipper items are listed as "no mapping yet" so they can be reviewed and added.
* Vulnerabilities: CVE IDs from Nipper's NIST NVD section and Cisco advisory IDs from its PSIRT section are
  compared with NetAudit matches from the given intelligence bundle.
* STIG: Nipper's STIG summary (V-ID, category, status) is listed; with --stig-csv (NetAudit checklist export)
  statuses are compared per V-ID.
"""
from __future__ import annotations

import argparse
import csv
import html
import io
import json
import re
from collections import Counter
from pathlib import Path

# Nipper item -> NetAudit checks that cover it. "-" marks items NetAudit deliberately does not report.
MAPPING: dict[str, tuple[str, ...]] = {
    "TNA-FLT-0018": ("CISCO-059",), "TNA-FLT-0021": ("CISCO-060",), "TNA-ROUT-0004": ("CISCO-074", "CISCO-075"),
    "TNA-FLT-0004": ("CISCO-062",), "TNA-FLT-0007": ("CISCO-063",), "TNA-FLT-0024": ("CISCO-061", "CISCO-058"),
    "TNA-TIME-0004": ("CISCO-070",), "TNA-ADM-0047": ("CISCO-068",), "TNA-ATH-0010": ("CISCO-072",),
    "TNA-FLT-0005": ("CISCO-064",), "TNA-FLT-0006": ("CISCO-084",), "TNA-SNMP-0001": ("CISCO-003",),
    "TNA-SNMP-0011": ("CISCO-077",), "TNA-TIME-0008": ("CISCO-037",), "TNA-ATH-0018": ("CISCO-073",),
    "TNA-ATH-0027": ("CISCO-073",), "TNA-ATH-0030": ("CISCO-073",), "TNA-ATH-0028": ("CISCO-073",),
    "TNA-ATH-0029": ("CISCO-073",), "TNA-PRO-0012": ("CISCO-042",), "TNA-SNMP-0018": ("CISCO-078",),
    "TNA-SNMP-0007": ("CISCO-076",), "TNA-SNMP-0006": ("CISCO-034",), "TNA-FLT-0017": ("CISCO-061", "CISCO-058"),
    "TNA-FLT-0014": ("CISCO-065",), "TNA-FLT-0015": ("CISCO-065",), "TNA-INTR-0001": ("CISCO-069",),
    "TNA-PRO-0013": ("CISCO-043",), "TNA-ADM-0024": ("CISCO-071",), "TNA-FLT-0026": ("CISCO-066", "CISCO-058"),
    "TNA-INTR-0002": ("CISCO-080",), "TNA-BAN-0002": ("CISCO-079",), "TNA-PRO-0015": ("CISCO-049",), "TNA-INTR-0004": ("CISCO-046",),
    "TNA-FLT-0019": ("-",), "TNA-FLT-0022": ("-",), "TNA-FLT-0025": ("-",), "TNA-FLT-0020": ("-",),
    "TNA-FLT-0023": ("-",), "TNA-FLT-0009": ("-",), "TNA-ROUT-0006": ("-",),
}
# Items reviewed on an IOS XE router where NetAudit's check deliberately did not fire.
KNOWN_DISAGREEMENT = {
    "TNA-PRO-0015": "BPDU Guard only applies to switch access ports; a router with no switchports has none.",
    "TNA-FLT-0006": "In the review, Nipper's match came from a route filter (distribute-list), which does not filter traffic.",
    "TNA-SNMP-0011": "A TFTP server list matters only with a read-write community; CISCO-077 fires when RW exists.",
    "TNA-INTR-0004": "Listed interfaces were Layer 3 (Nipper's own table shows 'Switchport: No').",
}
NOT_REPORTED_REASON = {
    "TNA-FLT-0019": "Permitting a subnet is normal ACL practice; broad sources raise CISCO-059/060/062 severity instead.",
    "TNA-FLT-0022": "As TNA-FLT-0019.", "TNA-FLT-0025": "Port ranges appear in the evidence of the service findings.",
    "TNA-FLT-0020": "As TNA-FLT-0019.", "TNA-FLT-0023": "As TNA-FLT-0019.",
    "TNA-FLT-0009": "Informational item stating that no ICMP permits were found.",
    "TNA-ROUT-0006": "'no ip classless' is obsolete guidance and breaks default routing on modern IOS XE.",
}


def _section(h: str, start_id: str, end_ids: tuple[str, ...]) -> str:
    s = h.find(f'id="{start_id}"')
    if s < 0:
        return ""
    ends = [h.find(f'id="{e}"', s + 1) for e in end_ids]
    ends = [e for e in ends if e > s]
    return h[s:min(ends) if ends else len(h)]


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", fragment))).strip()


def parse_nipper(h: str) -> dict:
    security = []
    heads = list(re.finditer(r'<h2 id="SECURITY\.([^"]+)"([^>]*)>(.*?)</h2>', h, re.S))
    for i, m in enumerate(heads):
        anchor = m.group(1)
        if anchor.split(".")[0] in ("INTRO", "CONCLUSIONS", "RECOMMENDATIONS", "MITIGATION"):
            continue
        segment = h[m.end(): heads[i + 1].start() if i + 1 < len(heads) else m.end() + 200000]
        tid = anchor if re.fullmatch(r"TNA-[A-Z]+-\d{4}", anchor) else (re.search(r"TID:\s*(TNA-[A-Z]+-\d{4})", segment) or [None, None])[1]
        rating = re.search(r'class="sect-(\w+)"', m.group(2))
        if tid:
            security.append({"id": tid, "rating": {"Med": "Medium", "Info": "Informational"}.get((rating.group(1) if rating else "").capitalize(),
                                                                                            (rating.group(1) if rating else "").capitalize()),
                             "title": _text(m.group(3))})
    nvd = _section(h, "NISTNVD", ("PSIRTAUDIT", "STIG", "CONFIG", "RAW", "APPENDIX"))
    psirt = _section(h, "PSIRTAUDIT", ("STIG", "CONFIG", "RAW", "APPENDIX"))
    stig_part = _section(h, "STIG", ("CONFIG", "RAW", "APPENDIX"))
    stig = []
    for row in re.finditer(r"<tr>\s*<td>(SRG-[^<]+)</td>\s*<td>([^<]*)</td>\s*<td>(CAT-[I]+)</td>\s*<td><img class=\"(\w+?)ActionIcon\"[^>]*/?>\s*</td>.*?<a href=\"#STIG\.\d+\.(V-\d+)\">", stig_part, re.S):
        stig.append({"vid": row.group(5), "srg": row.group(1).strip(), "cci": row.group(2).strip(), "category": row.group(3),
                     "status": {"pass": "Not a Finding", "fail": "Open"}.get(row.group(4).lower(), "Not Reviewed")})
    return {"security": security, "nvd_cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", nvd))),
            "psirt_advisories": sorted(set(re.findall(r"cisco-sa-[\w-]+", psirt))),
            "psirt_cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", psirt))), "stig": stig}


def run_netaudit(config: str, name: str, bundle: bytes | None, trusted: str | None) -> dict:
    from . import intel
    from .assessment import run_rules
    from .parser import parse_config
    parsed = parse_config(config, name)
    findings = run_rules(parsed).findings
    vulns, note, records, version = [], "", [], None
    if bundle:
        if not trusted:
            raise SystemExit("--trusted-key is required with --bundle")
        _, kid = intel.parse_public_key(trusted)
        verified = intel.verify_bundle(bundle, {kid: trusted.strip()})
        family, version, _ = intel.device_os(parsed.vendor, parsed.metadata.get("device_facts", {}))
        records = [r for r in verified.records if any(a["os_family"] == family for a in r["affected"])]
        vulns, note = intel.match_device(parsed.vendor, parsed.metadata.get("device_facts", {}), config, records,
                                         {"bundle_version": verified.manifest.get("bundle_version", "")})
    from . import stig_checks
    from .redaction import redact_config
    builtin = stig_checks.run_all("\n".join(redact_config(config)), parsed.vendor)
    return {"rules": Counter(f.rule_id for f in findings), "vulns": vulns, "note": note, "records": records, "stig_checks": builtin,
            "version": version, "facts": parsed.metadata.get("device_facts", {})}


def explain_missing(ids: list[str], na: dict) -> dict[str, str]:
    """Why NetAudit did not report a CVE or advisory that Nipper lists."""
    from . import intel
    version = na.get("version")
    if not version:
        return {i: na.get("note") or "No intelligence bundle was used." for i in ids}
    by_key: dict[str, list[dict]] = {}
    for r in na.get("records", []):
        for k in {r["id"], *(r.get("cves") or []), *(r.get("advisory_ids") or [])}:
            by_key.setdefault(k, []).append(r)
    not_affected = {k: v for v in na["vulns"] if v["status"] == "not_affected" for k in [v["vuln_id"], *v["cves"], *v["advisory_ids"]]}
    out = {}
    for i in ids:
        if i in not_affected:
            out[i] = "Not affected: " + not_affected[i]["reason"]
            continue
        recs = by_key.get(i)
        if not recs:
            out[i] = ("Not in the bundle for this OS: NVD gives no affected version for it (product listed without a version) "
                      "or it concerns another product.")
            continue
        family = next((a["os_family"] for r in recs for a in r["affected"]), "")
        train = ".".join(version.split(".")[:2]) + "."
        listed = sorted({v for r in recs for a in r["affected"] for v in a["versions"] if (intel.normalise(family, v) or v).startswith(train)},
                        key=lambda v: intel.version_key(family, v))
        ranges = [intel._range_text(rg) for r in recs for a in r["affected"] for rg in a.get("ranges", [])]
        parts = []
        if listed:
            parts.append(f"affected {train}x versions listed: {', '.join(listed[:8])}{' …' if len(listed) > 8 else ''}")
        if ranges:
            parts.append("affected ranges: " + "; ".join(ranges[:4]))
        out[i] = (f"{version} is not affected according to the advisory data ({'; '.join(parts) or 'other releases only'}). "
                  "Nipper appears to match the release train rather than the exact build.")
    return out


def compare(nip: dict, na: dict, stig_csv: str | None = None, stig_ids: dict[str, str] | None = None) -> dict:
    fired = set(na["rules"])
    rows = []
    for item in nip["security"]:
        targets = MAPPING.get(item["id"])
        if targets is None:
            outcome, detail = "No mapping yet", "Review this Nipper item and add it to the mapping."
        elif targets == ("-",):
            outcome, detail = "Not reported by design", NOT_REPORTED_REASON.get(item["id"], "")
        elif fired & set(targets):
            outcome, detail = "Matched", ", ".join(sorted(fired & set(targets)))
        else:
            outcome = "Nipper only"
            detail = "Mapped checks did not fire: " + ", ".join(targets) + ". " + KNOWN_DISAGREEMENT.get(item["id"], "Confirm whether Nipper's item is real.")
        rows.append({**item, "outcome": outcome, "netaudit": detail})
    mapped_targets = {t for ts in MAPPING.values() for t in ts}
    extra = sorted(r for r in fired if r not in mapped_targets and not r.startswith("GEN-"))
    live = [v for v in na["vulns"] if v["status"] != "not_affected"]
    na_cves = {c for v in live for c in (v["cves"] or [])} | {v["vuln_id"] for v in live if v["vuln_id"].startswith("CVE-")}
    na_sa = {a for v in live for a in (v.get("advisory_ids") or [])} | {v["vuln_id"] for v in live if v["vuln_id"].startswith("cisco-sa-")}
    nvd = set(nip["nvd_cves"])
    sa = set(nip["psirt_advisories"])
    stig_rows = []
    if stig_csv:
        mine = {r["Vuln ID"]: r["Status"] for r in csv.DictReader(io.StringIO(stig_csv))}
        for s in nip["stig"]:
            stig_rows.append({**s, "netaudit": mine.get(s["vid"], "not in NetAudit checklist")})
    elif stig_ids:
        from .stig import STATUS
        for s in nip["stig"]:
            sid = stig_ids.get(s["vid"], "")
            got = na.get("stig_checks", {}).get(sid)
            stig_rows.append({**s, "stig_id": sid, "netaudit": STATUS[got["result"]] if got else "Not Reviewed",
                              "reason": got["reason"] if got else "No built-in check for this rule."})
    counts = Counter(r["outcome"] for r in rows)
    return {"security": rows, "security_counts": dict(counts), "netaudit_only": extra,
            "nvd": {"both": sorted(nvd & na_cves), "nipper_only": sorted(nvd - na_cves), "netaudit_only": sorted(na_cves - nvd)},
            "psirt": {"both": sorted(sa & na_sa), "nipper_only": sorted(sa - na_sa), "netaudit_only": sorted(na_sa - sa)},
            "why": explain_missing(sorted((nvd - na_cves) | (sa - na_sa)), na) if na.get("version") else {},
            "published": {k: v["published"][:10] for v in live for k in [v["vuln_id"], *v["cves"], *v["advisory_ids"]]},
            "stig": stig_rows or nip["stig"], "stig_compared": bool(stig_rows), "vuln_note": na["note"], "vulns_evaluated": bool(na["vulns"]) or bool(na["note"])}


def markdown(result: dict, nip: dict) -> str:
    sc = result["security_counts"]
    m = sum(1 for r in result["security"] if r["outcome"] == "Matched")
    judged = m + sc.get("Nipper only", 0)
    lines = ["# NetAudit compared with Nipper", "",
             "## Best-practice findings", "",
             f"Nipper items: {len(result['security'])}. Matched: {m}. Nipper only: {sc.get('Nipper only', 0)}. "
             f"Not reported by design: {sc.get('Not reported by design', 0)}. No mapping yet: {sc.get('No mapping yet', 0)}.",
             f"Agreement on mapped items NetAudit is meant to report: {m}/{judged} ({(100 * m / judged) if judged else 0:.0f}%).", "",
             f"NetAudit checks that fired with no Nipper counterpart: {', '.join(result['netaudit_only']) or 'none'}.", "",
             "| Nipper ID | Rating | Nipper finding | Outcome | NetAudit |", "|---|---|---|---|---|"]
    lines += [f"| {r['id']} | {r['rating']} | {r['title']} | {r['outcome']} | {r['netaudit']} |" for r in result["security"]]
    for key, label in (("nvd", "NIST NVD CVEs"), ("psirt", "Cisco PSIRT advisories")):
        v = result[key]
        lines += ["", f"## {label}", "",
                  f"Both: {len(v['both'])}. Nipper only: {len(v['nipper_only'])}. NetAudit only: {len(v['netaudit_only'])}."]
        if not result["vulns_evaluated"]:
            lines.append("NetAudit was run without an intelligence bundle, so all Nipper items appear as Nipper only. Re-run with --bundle.")
        why = result.get("why") or {}
        if v["nipper_only"] and why:
            groups = Counter(_why_group(why.get(x, "")) for x in v["nipper_only"])
            lines += ["", "Why NetAudit does not report Nipper's extra items: " + "; ".join(f"{g}: {n}" for g, n in groups.most_common()) + ".",
                      "", "| Nipper only | Reason |", "|---|---|"]
            lines += [f"| {x} | {why.get(x, '')} |" for x in v["nipper_only"][:300]]
        elif v["nipper_only"]:
            lines.append("Nipper only: " + ", ".join(v["nipper_only"][:200]))
        if v["netaudit_only"]:
            pub = result.get("published") or {}
            lines += ["", "NetAudit only (published date): " + ", ".join(f"{x} ({pub.get(x, '?')})" for x in v["netaudit_only"][:200])]
    if result["vuln_note"]:
        lines += ["", f"NetAudit note: {result['vuln_note']}"]
    st = result["stig"]
    lines += ["", "## DISA STIG", "", f"Nipper STIG rules: {len(st)} ({', '.join(f'{k} {v}' for k, v in Counter(s['status'] for s in st).items())})."]
    if result["stig_compared"]:
        agree = sum(1 for s in st if s["status"] == s["netaudit"])
        lines += [f"Same status in NetAudit: {agree}/{len(st)}.", "", "| V-ID | STIG ID | Category | Nipper | NetAudit | NetAudit reason |",
                  "|---|---|---|---|---|---|"]
        lines += [f"| {s['vid']} | {s.get('stig_id', '')} | {s['category']} | {s['status']} | {s['netaudit']} | {s.get('reason', '')} |"
                  for s in sorted(st, key=lambda r: (r["status"] == r["netaudit"], r["vid"]))]
    return "\n".join(lines) + "\n"


def _why_group(text: str) -> str:
    if text.startswith("Not affected"):
        return "required feature not configured"
    if text.startswith("Not in the bundle"):
        return "no affected version in NVD for this OS"
    if "is not affected according to" in text:
        return "exact build not affected (Nipper matches the release train)"
    return "other"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.nipper_compare", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--nipper", required=True)
    p.add_argument("--config", required=True)
    p.add_argument("--bundle")
    p.add_argument("--trusted-key")
    p.add_argument("--stig-csv", help="NetAudit STIG checklist CSV for the same device")
    p.add_argument("--stig", help="the STIG benchmark Nipper used (DISA ZIP/XCCDF or SCAP data stream): compares NetAudit's built-in STIG checks")
    p.add_argument("--out", default="comparison")
    args = p.parse_args(argv)
    nip = parse_nipper(Path(args.nipper).read_text(encoding="utf-8", errors="replace"))
    config = Path(args.config).read_bytes().decode("utf-8", errors="replace")
    na = run_netaudit(config, Path(args.config).name, Path(args.bundle).read_bytes() if args.bundle else None,
                      Path(args.trusted_key).read_text() if args.trusted_key else None)
    stig_ids = None
    if args.stig:
        from .stig import parse_xccdf
        _, controls = parse_xccdf(Path(args.stig).read_bytes())
        stig_ids = {c["group_id"]: c["stig_id"] for c in controls}
    result = compare(nip, na, Path(args.stig_csv).read_text() if args.stig_csv else None, stig_ids)
    Path(args.out + ".md").write_text(markdown(result, nip), encoding="utf-8")
    with open(args.out + ".csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Section", "Nipper ID", "Rating", "Title", "Outcome", "NetAudit"])
        for r in result["security"]:
            w.writerow(["Best practice", r["id"], r["rating"], r["title"], r["outcome"], r["netaudit"]])
        for r in result["stig"] if result["stig_compared"] else []:
            w.writerow(["STIG", r["vid"], r["category"], r.get("stig_id", ""), "same" if r["status"] == r["netaudit"] else
                        f"Nipper {r['status']} / NetAudit {r['netaudit']}", r.get("reason", "")])
        for key in ("nvd", "psirt"):
            for kind in ("both", "nipper_only", "netaudit_only"):
                for x in result[key][kind]:
                    w.writerow([key.upper(), x, "", "", kind.replace("_", " "), (result.get("why") or {}).get(x, "") if kind == "nipper_only" else ""])
    print(json.dumps({"security": result["security_counts"], "netaudit_only": len(result["netaudit_only"]),
                      "nvd": {k: len(v) for k, v in result["nvd"].items()}, "psirt": {k: len(v) for k, v in result["psirt"].items()},
                      "stig_rules": len(result["stig"])}, indent=1))
    print(f"Wrote {args.out}.md and {args.out}.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
