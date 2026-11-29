"""Robustness run over a directory of configurations (no ground truth needed).

    python -m app.corpus <dir> [--out report.json] [--limit N]

For every file: platform detection, every rule family, CIS evaluation, documentation and redaction. Reports crashes,
rule-family errors, CIS checks that could not complete, slow files and possible secret leaks (a token the redactor
removed that reappears in any output). Exit code 1 if any crash, error or leak is found.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import traceback
from collections import Counter, defaultdict
from pathlib import Path

from .assessment import mask_reused_secrets, rule_outcomes, run_rules
from .parser import AUDITED_VENDORS, parse_config
from .redaction import redact_config

SKIP_SUFFIX = {".png", ".jpg", ".json", ".md", ".bazel", ".ref", ".py", ".java", ".gz", ".zip", ".yml", ".yaml", ".csv"}
TOKEN = re.compile(r"[^\s\"',:;()\[\]{}<>=]+")


def _leaks(raw: str, outputs: str) -> list[str]:
    redacted = redact_config(raw)
    kept = {w for line in redacted for w in TOKEN.findall(line)}
    removed = set()
    for a, b in zip(raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"), redacted):
        if a != b:
            removed |= {w for w in TOKEN.findall(a) if len(w) >= 6} - kept
    words = set(TOKEN.findall(outputs))
    return sorted(w for w in removed if w in words)


def run_file(path: Path) -> dict:
    from . import cis
    from .main import _document
    rec = {"file": str(path), "vendor": "", "status": "ok", "errors": [], "cis": "", "cis_errors": [], "leaks": [], "seconds": 0.0}
    t = time.perf_counter()
    try:
        from fastapi import HTTPException

        from .main import _decode_config
        try:
            raw = _decode_config(path.read_bytes(), path.name)
        except HTTPException:
            rec["status"] = "rejected"
            return rec
        cfg = parse_config(raw, path.name)
        rec["vendor"] = cfg.vendor
        if cfg.vendor not in AUDITED_VENDORS:
            rec["status"] = "unrecognised"
            return rec
        run = run_rules(cfg)
        mask_reused_secrets(raw, run.findings)     # as the audit pipeline does (main._build_audit)
        outcomes = rule_outcomes(cfg, run.findings, run.findings, run.errors, None, True)
        rec["errors"] = [f"{k}: {v}" for k, v in run.errors.items()]
        rec["findings"] = len(run.findings)
        res = cis.evaluate_device(cfg, outcomes)
        if res:
            rec["cis"] = res["benchmark"]
            rec["cis_errors"] = [f"{r['id']}: {r['reason']}" for r in res["results"] if "could not complete" in r["reason"]]
        doc = _document(cfg)
        out = json.dumps([[f.model_dump() if hasattr(f, "model_dump") else str(f) for f in run.findings], outcomes, res, doc], default=str)
        rec["leaks"] = _leaks(raw, out)
        if rec["errors"] or rec["cis_errors"]:
            rec["status"] = "error"
        if rec["leaks"]:
            rec["status"] = "leak"
    except Exception as exc:  # noqa: BLE001
        rec["status"] = "crash"
        rec["errors"] = [f"{type(exc).__name__}: {exc}", traceback.format_exc(limit=4)]
    finally:
        rec["seconds"] = round(time.perf_counter() - t, 3)
    return rec


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("directory")
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args(argv)
    files = [p for p in sorted(Path(a.directory).rglob("*")) if p.is_file() and p.suffix.lower() not in SKIP_SUFFIX
             and ".git" not in p.parts and p.stat().st_size < 5_000_000]
    if a.limit:
        files = files[:a.limit]
    recs = [run_file(p) for p in files]
    by_vendor: dict[str, Counter] = defaultdict(Counter)
    for r in recs:
        by_vendor[r["vendor"] or "unreadable"][r["status"]] += 1
    print(f"{len(recs)} files")
    for v, c in sorted(by_vendor.items(), key=lambda x: -sum(x[1].values())):
        print(f"  {v:22} " + "  ".join(f"{k} {n}" for k, n in c.most_common()))
    for st in ("crash", "error", "leak"):
        bad = [r for r in recs if r["status"] == st]
        if bad:
            print(f"\n{st.upper()} ({len(bad)})")
            for r in bad[:15]:
                print(f"  {r['file']}: {(r['leaks'] or r['errors'] + r['cis_errors'])[:3]}")
    slow = sorted(recs, key=lambda r: -r["seconds"])[:3]
    print("\nslowest: " + ", ".join(f"{Path(r['file']).name} {r['seconds']}s" for r in slow))
    if a.out:
        Path(a.out).write_text(json.dumps(recs, indent=1))
    return 1 if any(r["status"] in ("crash", "error", "leak") for r in recs) else 0


if __name__ == "__main__":
    sys.exit(main())
