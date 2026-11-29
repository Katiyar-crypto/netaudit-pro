"""Registry of vendor packs (platforms added in v2.1). Imported lazily by the engine to avoid import cycles."""
from __future__ import annotations

from functools import lru_cache


@lru_cache(maxsize=1)
def packs() -> dict:
    from . import asa, eos, junos, nxos, panos
    return {p.PACK.vendor: p.PACK for p in (asa, nxos, junos, panos, eos)}


def pack_for(vendor: str):
    return packs().get(vendor)


def rule_for(rule_id: str):
    for pack in packs().values():
        for rule in pack.rules:
            if rule.id == rule_id:
                return pack, rule
    return None, None
