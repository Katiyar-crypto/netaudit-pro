"""CIS Benchmark support: registry, per-device selection, evaluation and title import from the user's CIS PDF."""
from __future__ import annotations

import re
from functools import lru_cache

from ..packs.base import Ctx
from .engine import Benchmark, evaluate, load_index

ATTRIBUTION = ("CIS Benchmarks are published by the Center for Internet Security, Inc. (cisecurity.org) under the "
               "CC BY-NC-SA 4.0 licence. NetAudit evaluates recommendations with its own checks; recommendation text "
               "comes only from a benchmark PDF imported by the user. Results are not CIS-certified.")


def _ver(facts: dict) -> tuple[int, ...]:
    v = str(facts.get("os_build") or facts.get("os_version") or "")
    return tuple(int(x) for x in re.findall(r"\d+", v)[:2])


def _ios_ctx(parsed):
    return Ctx(parsed.raw)


@lru_cache(maxsize=1)
def registry() -> dict[str, Benchmark]:
    from ..parser import CISCO_IOS
    from . import cisco_iosxe
    out = {}

    def add(key, vendor, checks, applies, context):
        idx = load_index(key)
        out[key] = Benchmark(key, idx["name"], idx["version"], vendor, idx["recommendations"], checks, applies, context)

    is_xe = lambda f: "xe" in str(f.get("os_name", "")).lower()
    add("iosxe17", CISCO_IOS, cisco_iosxe.CHECKS, lambda f: is_xe(f) and _ver(f)[:1] != (16,), _ios_ctx)
    add("iosxe16", CISCO_IOS, cisco_iosxe.CHECKS16, lambda f: is_xe(f) and _ver(f)[:1] == (16,), _ios_ctx)
    for module in ("cisco_asa", "cisco_nxos", "juniper", "paloalto", "arista", "fortinet"):
        try:
            mod = __import__(f"{__name__}.{module}", fromlist=["BENCHMARKS"])
        except ModuleNotFoundError:
            continue
        for key, vendor, checks, applies, context in mod.BENCHMARKS:
            add(key, vendor, checks, applies, context)
    return out


def select(vendor: str, facts: dict) -> Benchmark | None:
    for b in registry().values():
        if b.vendor == vendor and b.applies(facts or {}):
            return b
    return None


def evaluate_device(parsed, rule_results: list[dict]) -> dict:
    bench = select(parsed.vendor, parsed.metadata.get("device_facts", {}))
    if not bench:
        return {}
    outcomes = {r["rule_id"]: r["outcome"] for r in rule_results}
    return evaluate(bench, parsed, outcomes)


# --------------------------------------------------------------------------- titles from the user's PDF
_HEAD = re.compile(r"(\d+(?:\.\d+)+)\s+(.+?)\s*\((Automated|Manual)\)\s*$")


def titles_from_pdf(data: bytes) -> tuple[str | None, str | None, dict[str, str]]:
    """Return (benchmark key, version, {recommendation id: title}) parsed from a CIS benchmark PDF."""
    import io

    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data))
    text = "\n".join((p.extract_text() or "") for p in reader.pages)
    lines = text.replace("\f", "\n").split("\n")
    titles: dict[str, str] = {}
    for i, l in enumerate(lines):
        if not l.strip().startswith("Profile Applicability"):
            continue
        buf, j = [], i - 1
        while j >= 0 and len(buf) < 4:
            s = lines[j].strip()
            if s and not re.match(r"^(Page \d+|Internal Only - General)$", s):
                buf.insert(0, s)
                if re.match(r"^\d+(\.\d+)+\s", s):
                    break
            j -= 1
        m = _HEAD.search(" ".join(buf))
        if m and m.group(1) not in titles:
            titles[m.group(1)] = m.group(2)
    head = " ".join(lines[:80])
    version = (re.search(r"\bv(\d+\.\d+\.\d+)\b", head) or [None, None])[1]
    key = None
    for b in registry().values():
        ids = {r[0] for r in b.recommendations}
        if b.version == version and _name_in(b.name, head) and ids == set(titles):
            key = b.key
    return key, version, titles


def _name_in(name: str, head: str) -> bool:
    core = name.replace("CIS ", "").replace(" Benchmark", "")
    return all(w.lower() in head.lower() for w in core.split()[:3])
