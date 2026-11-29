"""Read-only configuration snapshot comparison."""
from __future__ import annotations
import difflib
import re
from collections import Counter
from .parser import parse_config
from .rules import audit_config

from .redaction import mask_values, redact_config, redact_line, redact_lines, shared_secret_values


def _safe_line(line: str) -> str:
    """Backwards-compatible single-line redaction (see app.redaction)."""
    return redact_line(line).rstrip()

def compare_configs(baseline_text: str, current_text: str,
                    baseline_name: str = "baseline.cfg",
                    current_name: str = "current.cfg") -> dict:
    base = parse_config(baseline_text, baseline_name)
    curr = parse_config(current_text, current_name)
    if base.vendor != curr.vendor:
        raise ValueError("Baseline and current configurations must be from the same supported vendor.")
    secrets = sorted(set(shared_secret_values(baseline_text)) | set(shared_secret_values(current_text)), key=len, reverse=True)
    base_lines = [mask_values(x.rstrip(), secrets) for x in redact_lines(baseline_text.replace("\r\n","\n").replace("\r","\n").splitlines())]
    curr_lines = [mask_values(x.rstrip(), secrets) for x in redact_lines(current_text.replace("\r\n","\n").replace("\r","\n").splitlines())]
    base_counts, curr_counts = Counter(base_lines), Counter(curr_lines)
    added, removed = [], []
    for line, count in (curr_counts - base_counts).items():
        if line.strip():
            added.extend([line] * count)
    for line, count in (base_counts - curr_counts).items():
        if line.strip():
            removed.extend([line] * count)
    base_ids = {f.rule_id for f in audit_config(base)}
    curr_ids = {f.rule_id for f in audit_config(curr)}
    added_findings = sorted(curr_ids - base_ids)
    resolved_findings = sorted(base_ids - curr_ids)
    diff = list(difflib.unified_diff(base_lines, curr_lines,
                                     fromfile=baseline_name, tofile=current_name,
                                     lineterm="", n=2))
    return {
        "vendor": curr.vendor,
        "baseline": {"filename": baseline_name, "hostname": base.hostname,
                     "device_facts": base.metadata.get("device_facts", {})},
        "current": {"filename": current_name, "hostname": curr.hostname,
                    "device_facts": curr.metadata.get("device_facts", {})},
        "lines_added": len(added), "lines_removed": len(removed),
        "added_lines": added[:200], "removed_lines": removed[:200],
        "new_finding_rule_ids": added_findings,
        "resolved_finding_rule_ids": resolved_findings,
        "unified_diff": diff[:500],
        "truncated": len(added)>200 or len(removed)>200 or len(diff)>500,
        "note": "Comparison is line-based. Secret-like values are redacted, but validate results manually; this is not a semantic configuration diff."
    }
