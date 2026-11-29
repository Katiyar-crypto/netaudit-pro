"""CIS Benchmark evaluation.

NetAudit ships, per benchmark, only the recommendation numbers, profile levels and assessment types (data/*.json)
and its own check logic (the platform modules). Recommendation titles and text stay in the user's own copy of
the CIS PDF: importing that PDF (Coverage and compliance > CIS) stores the titles locally for display.

A check is built from small predicates over a `Ctx` (see packs.base): each returns (status, reason, evidence)
with status PASS, FAIL, NOT_APPLICABLE or MANUAL. Results are computed when the audit runs and stored with the
device, like the built-in DISA STIG checks.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..packs.base import Ctx

DATA = Path(__file__).parent / "data"
Hit = tuple[str, int | None]
Res = tuple[str, str, list[Hit]]

PASS, FAIL, NA, MANUAL = "PASS", "FAIL", "NOT_APPLICABLE", "MANUAL"


@dataclass
class Env:
    ctx: Ctx
    raw: str
    outcomes: dict[str, str]       # NetAudit rule outcomes for the device (rule_id -> PASS/FAIL/...)
    parsed: object = None          # ParsedConfig (FortiOS tree helpers use it)


Check = Callable[[Env], Res]


def _label(rx: str) -> str:
    rx = rx.replace(r"\d+", "<n>").replace(r"\S+", "<name>").replace(r"\d", "<n>")
    s = re.sub(r"\\s[\*\+]?|\\b|\(\?[:!=i][^)]*\)|[\^\$]", " ", rx)
    s = re.sub(r"\\(.)", r"\1", s)
    s = re.sub(r"\[[^\]]*\]|\{[^}]*\}|\(([^()|]*)\|[^()]*\)|[()?*+]", lambda m: m.group(1) or "", s)
    return " ".join(s.split()).strip(" .|")


# --------------------------------------------------------------------------- predicates
def present(rx: str, what: str | None = None) -> Check:
    def f(e: Env) -> Res:
        hits = e.ctx.find(rx)
        return (PASS, f"Configured: {hits[0][0]}", hits[:3]) if hits else (FAIL, f"Not configured: {what or _label(rx)}", [])
    return f


def absent(rx: str, what: str | None = None) -> Check:
    def f(e: Env) -> Res:
        hits = e.ctx.find(rx)
        return (FAIL, f"Found {len(hits)}: {hits[0][0]}" + (" …" if len(hits) > 1 else ""), hits[:8]) if hits \
            else (PASS, f"Not present: {what or _label(rx)}", [])
    return f


def number(rx: str, ok: Callable[[int], bool], need: str, missing: str = FAIL, default_note: str = "") -> Check:
    """rx captures one integer; every match must satisfy ok()."""
    def f(e: Env) -> Res:
        hits = e.ctx.find(rx)
        if not hits:
            return (missing, f"Not configured ({need}){default_note}", [])
        bad = [h for h in hits if not ok(int(re.search(rx, h[0], re.I).group(1)))]
        return (FAIL, f"Does not meet {need}: {bad[0][0]}", bad[:5]) if bad else (PASS, f"Meets {need}: {hits[0][0]}", hits[:3])
    return f


def each_block(header: str, child_rx: str, need: str, skip: Callable[[list[Hit]], bool] | None = None,
               none: str = NA) -> Check:
    """Every top-level block matching header must contain a child matching child_rx."""
    def f(e: Env) -> Res:
        blocks = [(h, k) for h, k in e.ctx.blocks(header) if not (skip and skip(k))]
        if not blocks:
            return (none, f"No {_label(header)} block configured", [])
        bad = [h for h, k in blocks if not any(re.search(child_rx, t, re.I) for t, _ in k)]
        return (FAIL, f"{len(bad)} of {len(blocks)} {_label(header)} block(s) without {need}", bad[:8]) if bad \
            else (PASS, f"All {len(blocks)} {_label(header)} block(s) have {need}", [blocks[0][0]])
    return f


def rules(*rule_ids: str) -> Check:
    """Decided by existing NetAudit checks: any FAIL -> FAIL; all PASS/NA -> PASS/NA."""
    def f(e: Env) -> Res:
        got = {r: e.outcomes.get(r, "NOT_ASSESSED") for r in rule_ids}
        if any(v == "FAIL" for v in got.values()):
            return (FAIL, "NetAudit check failed: " + ", ".join(r for r, v in got.items() if v == "FAIL"), [])
        if all(v == "NOT_APPLICABLE" for v in got.values()):
            return (NA, "Feature not configured (" + ", ".join(rule_ids) + ")", [])
        if all(v in ("PASS", "NOT_APPLICABLE") for v in got.values()):
            return (PASS, "NetAudit check passed: " + ", ".join(rule_ids), [])
        return (MANUAL, "NetAudit check needs review: " + ", ".join(f"{r} {v.lower()}" for r, v in got.items()), [])
    return f


def manual(why: str) -> Check:
    f = lambda e: (MANUAL, why, [])  # noqa: E731
    f.manual_only = True
    return f


def when(rx: str, check: Check, otherwise: str = "Feature not configured") -> Check:
    """Applies only if rx matches some statement; otherwise Not applicable."""
    def f(e: Env) -> Res:
        return check(e) if e.ctx.has(rx) else (NA, otherwise, [])
    return f


def all_of(*checks: Check) -> Check:
    def f(e: Env) -> Res:
        res = [c(e) for c in checks]
        for status in (FAIL, MANUAL):
            bad = [r for r in res if r[0] == status]
            if bad:
                return (status, "; ".join(r[1] for r in bad), [h for r in bad for h in r[2]][:8])
        if all(r[0] == NA for r in res):
            return res[0]
        return (PASS, "; ".join(r[1] for r in res if r[0] == PASS), [h for r in res for h in r[2]][:6])
    return f


def any_of(*checks: Check) -> Check:
    def f(e: Env) -> Res:
        res = [c(e) for c in checks]
        ok = [r for r in res if r[0] == PASS]
        if ok:
            return ok[0]
        return (FAIL, " / ".join(r[1] for r in res), [h for r in res for h in r[2]][:6])
    return f


def custom(fn: Callable[[Env], Res]) -> Check:
    return fn


# --------------------------------------------------------------------------- benchmarks
@dataclass
class Benchmark:
    key: str
    name: str
    version: str
    vendor: str
    recommendations: list[list]         # [id, level, "A"/"M"]
    checks: dict[str, Check]
    applies: Callable[[dict], bool]     # device facts -> bool
    context: Callable[[object], Ctx]    # ParsedConfig -> Ctx


def load_index(key: str) -> dict:
    return json.loads((DATA / f"{key}.json").read_text(encoding="utf-8"))


def evaluate(bench: Benchmark, parsed, outcomes: dict[str, str]) -> dict:
    env = Env(ctx=bench.context(parsed), raw=parsed.raw, outcomes=outcomes, parsed=parsed)
    from ..redaction import mask_values, redact_line, shared_secret_values
    secrets = shared_secret_values(parsed.raw)
    results = []
    for rid, level, kind in bench.recommendations:
        check = bench.checks.get(rid)
        if check is None:
            status, reason, ev = MANUAL, "Not evaluated by NetAudit; review against the benchmark.", []
        else:
            try:
                status, reason, ev = check(env)
            except Exception as exc:  # noqa: BLE001 - one failing check never stops the rest
                status, reason, ev = MANUAL, f"Check could not complete ({type(exc).__name__}); review manually.", []
        results.append({"id": rid, "level": level, "assessment": "Automated" if kind == "A" else "Manual",
                        "status": status, "automated": check is not None and not _is_manual(check),
                        "reason": mask_values(redact_line(reason), secrets),
                        "evidence": [mask_values(redact_line(t), secrets) for t, _ in ev[:8]], "lines": [n for _, n in ev[:8]]})
    return {"benchmark": bench.key, "name": bench.name, "version": bench.version, "results": results, "summary": summarise(results)}


def _is_manual(check: Check) -> bool:
    return getattr(check, "__name__", "") == "<lambda>" and getattr(check, "__qualname__", "").startswith("manual")


def summarise(results: list[dict]) -> dict:
    out = {}
    for lvl in (1, 2, None):
        rs = [r for r in results if lvl is None or r["level"] <= lvl]
        p = sum(1 for r in rs if r["status"] == PASS)
        f = sum(1 for r in rs if r["status"] == FAIL)
        key = "all" if lvl is None else f"level{lvl}"
        out[key] = {"total": len(rs), "pass": p, "fail": f, "not_applicable": sum(1 for r in rs if r["status"] == NA),
                    "manual": sum(1 for r in rs if r["status"] == MANUAL), "score": round(100 * p / (p + f)) if p + f else None}
    return out
