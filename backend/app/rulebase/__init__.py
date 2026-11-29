"""Firewall rule-base analysis shared by Cisco ASA, Palo Alto PAN-OS and FortiGate (see model.py)."""
from __future__ import annotations

from .model import (AddrSet, Coverage, FwRule, RuleBase, SvcSet, Tokens, coverage, evidence_coverage,  # noqa: F401
                    risky_from_any)


def shadowed(bases: list[RuleBase]) -> list[tuple[str, int | None]]:
    return [evidence_coverage(c) for rb in bases for c in coverage(rb) if c.conflict]


def redundant(bases: list[RuleBase]) -> list[tuple[str, int | None]]:
    return [evidence_coverage(c) for rb in bases for c in coverage(rb) if not c.conflict]


def exposed_services(bases: list[RuleBase], only_exposed: bool = True) -> list[tuple[str, int | None]]:
    out = []
    for rb in bases:
        if not (rb.exposed or not only_exposed):
            continue
        blocked = {id(c.later) for c in coverage(rb) if c.conflict and c.earlier.action == "deny"}   # never reached
        out += [(f"{r.label} ({r.describe()}) allows {_names(names)} from any source", r.line)
                for r, names in risky_from_any(rb) if id(r) not in blocked]
    return out


def open_destination(bases: list[RuleBase], only_exposed: bool = True) -> list[tuple[str, int | None]]:
    """Allow rules whose destination is every address (ip-any-any rules are reported separately)."""
    out = []
    for rb in bases:
        if not (rb.exposed or not only_exposed):
            continue
        blocked = {id(c.later) for c in coverage(rb) if c.conflict and c.earlier.action == "deny"}
        for r in rb.rules:
            if not (r.enabled and r.action == "allow" and r.dst.is_everything_v4()) or id(r) in blocked or r.unmodelled.startswith("negat"):
                continue
            if r.src.is_everything_v4() and r.svc.any:
                continue
            out.append((f"{r.label} ({r.describe()}) allows traffic to any destination", r.line))
    return out


def _names(names: list[str], limit: int = 6) -> str:
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def summary(bases: list[RuleBase]) -> dict:
    """Counts for the configuration documentation and the corpus harness."""
    rules = [r for rb in bases for r in rb.rules]
    cov = [c for rb in bases for c in coverage(rb)]
    return {"rule_bases": len(bases), "rules": len(rules), "disabled": sum(not r.enabled for r in rules),
            "unmodelled": sum(bool(r.unmodelled) for r in rules), "shadowed": sum(c.conflict for c in cov),
            "redundant": sum(not c.conflict for c in cov)}
