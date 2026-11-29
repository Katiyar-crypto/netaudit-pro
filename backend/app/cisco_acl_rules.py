"""Context-aware ACL rules for Cisco IOS / IOS XE (CISCO-009, 011-014, 058-069, 084).

Only ACLs bound to interfaces are evaluated as traffic filters. Route filters
(distribute-list / route-map) are evaluated only for structural problems
(dead entries, duplicates, wildcard typos), never for "permitted services".
"""
from __future__ import annotations

import re

from .acl_engine import (ADMIN_SERVICES, CLEARTEXT_SERVICES, SENSITIVE_SERVICES, UNNECESSARY_SERVICES,
                         acl_contexts, broadest, coverage_analysis, describe, parse_acls, services_matching)
from .models import Finding
from .parser import ParsedConfig

LIST_LIMIT = 25



def _where(ace, aces) -> str:
    """'seq 20' for sequenced entries; 'entry 2' (position) for numbered ACLs, which carry no sequence numbers."""
    return f"seq {ace.seq}" if ace.seq else f"entry {next(i for i, a in enumerate(aces, 1) if a is ace)}"

def _f(rule_id, title, severity, category, description, impact, recommendation, evidence, section):
    return Finding(rule_id=rule_id, title=title, severity=severity, category=category, description=description,
                   impact=impact, recommendation=recommendation, evidence=[str(x) for x in evidence], section=section)


def _cap(items: list[str], noun: str = "entries") -> list[str]:
    extra = len(items) - LIST_LIMIT
    return items[:LIST_LIMIT] + ([f"… and {extra} more {noun}"] if extra > 0 else [])


def _norm(raw: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"^\d+\s+", "", raw)).strip().lower()


def _bindings_text(ctx: dict) -> list[str]:
    return [f"Bound: {where} -> {line}" for context, where, line in ctx.get("bindings", [])[:4]]


def audit_cisco_acls(cfg: ParsedConfig) -> list[Finding]:
    acls = parse_acls(cfg)
    contexts = acl_contexts(cfg)
    cfg.metadata["acl_model"] = {name: {"type": a["type"], "entries": len(a["aces"]),
                                        "contexts": sorted(contexts.get(name, {}).get("contexts", set()))}
                                 for name, a in acls.items()}
    out: list[Finding] = []

    for name, acl in acls.items():
        aces = acl["aces"]
        if not aces:
            continue
        ctx = contexts.get(name, {"contexts": set(), "bindings": []})
        kinds = ctx["contexts"]
        section = f"ip access-list {acl['type']} {name}"
        is_traffic = "traffic" in kinds

        # ---- structural checks: every ACL --------------------------------------------------
        seen, dupes = {}, []
        for ace in aces:
            key = _norm(ace.raw)
            if key in seen:
                dupes.append((ace, seen[key]))
            else:
                seen[key] = ace
        if dupes:
            out.append(_f("CISCO-011", "Duplicate ACL entries detected", "Low", "ACL Hygiene",
                f"ACL {name} contains {len(dupes)} entr{'y' if len(dupes) == 1 else 'ies'} identical to an earlier entry.",
                "Duplicate entries add complexity and make reviews and changes error-prone.",
                "Remove the duplicate entries after confirming with hit counters ('show access-lists').",
                [f"ACL: {name}"] + _cap([f"{d.raw}  (duplicate of seq {first.seq})" for d, first in dupes]),
                section))

        dupe_ids = {id(d) for d, _ in dupes}
        covered = [(later, earlier) for later, earlier in coverage_analysis(aces) if id(later) not in dupe_ids]
        if covered:
            conflicting = [(l, e) for l, e in covered if l.action != e.action]
            redundant = [(l, e) for l, e in covered if l.action == e.action]
            out.append(_f("CISCO-012", "ACL entries that can never match", "Medium" if conflicting else "Low", "ACL Analysis",
                f"In ACL {name}, {len(covered)} entr{'y is' if len(covered) == 1 else 'ies are'} fully covered by an earlier entry"
                + (f"; {len(conflicting)} of them have the opposite action, so their intended {conflicting[0][0].action} is never applied" if conflicting else "")
                + (f"; {len(redundant)} are redundant with the same action" if redundant else "") + ".",
                "Entries with the opposite action silently fail to enforce the intended policy; redundant entries inflate the rule base and hide real intent.",
                "Re-order or remove the covered entries. Entries with the opposite action indicate a policy error and should be reviewed first.",
                [f"ACL: {name}"] + _cap([f"{_where(l, aces)} {l.action} is covered by {_where(e, aces)} {e.action}" + (" [CONFLICT]" if l.action != e.action else "")
                                         for l, e in (conflicting + redundant)]),
                section))

        noncontig = [a for a in aces if a.noncontiguous]
        if noncontig:
            out.append(_f("CISCO-067", "ACL entries use non-contiguous wildcard masks", "Low", "ACL Analysis",
                f"ACL {name} has {len(noncontig)} entr{'y' if len(noncontig) == 1 else 'ies'} with non-contiguous wildcard masks, which match scattered address sets and are almost always typing errors.",
                "The entry matches different hosts than intended, which can both over-permit and break legitimate access.",
                "Replace each mask with the intended contiguous wildcard (for example 0.0.0.15 or 0.0.0.31) and verify the matched range.",
                [f"ACL: {name}"] + _cap([f"{a.raw}  (mask {', '.join(a.noncontiguous)})" for a in noncontig]), section))

        # ---- permit-all entries outside traffic filters -----------------------------------
        permit_all = [a for a in aces if a.is_permit_all or (acl["type"] == "standard" and a.action == "permit" and a.any_src)]
        if permit_all and not is_traffic and kinds & {"management", "nat", "classification", "crypto"}:
            out.append(_f("CISCO-009", "Management or service ACL permits any source", "Medium", "Access Control",
                f"ACL {name} is used for {', '.join(sorted(kinds))} but contains a permit-any entry, so it does not restrict the sources it is meant to restrict.",
                "Management services or features protected by this ACL are reachable from any address.",
                "Replace the permit-any entry with the specific approved sources and end the list with an explicit deny.",
                [f"ACL: {name}"] + [a.raw for a in permit_all[:5]] + _bindings_text(ctx), section))

        # ---- management ACL breadth -------------------------------------------------------
        if "management" in kinds and not is_traffic:
            broad = []
            for a in aces:
                if a.action != "permit" or a.any_src:
                    continue
                if acl["type"] == "extended" and not a.any_dst:
                    continue
                if broadest(a.src) < 24:
                    broad.append(a.raw)
            if broad:
                out.append(_f("CISCO-068", "Management ACL permits broad address ranges", "Low", "Management Access",
                    f"ACL {name} restricts management access but permits {len(broad)} network range(s) larger than a /24.",
                    "Every host in these ranges can reach the management service; a compromised workstation in any of them becomes a path to the device.",
                    "Limit management ACLs to dedicated jump hosts or a management subnet (/28-/24) and log denied attempts.",
                    [f"ACL: {name}"] + _bindings_text(ctx) + _cap(broad), section))

        if not is_traffic:
            continue

        # ---- traffic-filter analysis --------------------------------------------------------
        bindings = _bindings_text(ctx)
        catch_all = [a for a in aces if a.is_permit_all]
        if catch_all:
            first = catch_all[0]
            preceding_denies = sum(1 for a in aces[: aces.index(first)] if a.action == "deny")
            after = len(aces) - aces.index(first) - 1
            out.append(_f("CISCO-058", "Interface ACL permits all traffic", "High", "Network Filtering",
                f"Traffic ACL {name} contains '{first.raw}'. Everything not explicitly denied before seq {first.seq} is permitted"
                f" ({preceding_denies} deny entr{'y' if preceding_denies == 1 else 'ies'} precede it), so the list acts as a block-list rather than a filter."
                + (f" {after} entr{'y' if after == 1 else 'ies'} after it can never match." if after else ""),
                "Traffic that the permit entries were written to restrict is allowed anyway; new services and lateral movement are not filtered.",
                "Replace the permit-all entry with an explicit 'deny ip any any log' after the required permits, staged with hit-counter review.",
                [f"ACL: {name}"] + bindings + [f"Catch-all entry: {first.raw}"], section))

        others = [a for a in aces if a.action == "permit" and a.modelled and not a.is_permit_all]
        any_src = [a for a in others if a.any_src]
        any_dst = [a for a in others if a.any_dst]
        any_ip = [a for a in others if a.any_service and not (a.any_src or a.any_dst)]
        if any_src:
            out.append(_f("CISCO-059", "Interface ACL permits traffic from any source", "Medium", "Network Filtering",
                f"Traffic ACL {name} has {len(any_src)} permit entr{'y' if len(any_src) == 1 else 'ies'} with source 'any'.",
                "Any host, including untrusted or compromised ones, can reach the destinations and services in these entries.",
                "Restrict the source of each entry to the systems that require the access.",
                [f"ACL: {name}"] + bindings + _cap([describe(a) for a in any_src]), section))
        if any_dst:
            out.append(_f("CISCO-060", "Interface ACL permits traffic to any destination", "Medium", "Network Filtering",
                f"Traffic ACL {name} has {len(any_dst)} permit entr{'y' if len(any_dst) == 1 else 'ies'} with destination 'any'.",
                "The permitted sources can reach every destination behind this interface for the listed services.",
                "Restrict the destination of each entry to the specific servers or networks required.",
                [f"ACL: {name}"] + bindings + _cap([describe(a) for a in any_dst]), section))
        if any_ip:
            out.append(_f("CISCO-061", "Interface ACL permits all IP protocols between networks", "Low", "Network Filtering",
                f"Traffic ACL {name} has {len(any_ip)} permit entr{'y' if len(any_ip) == 1 else 'ies'} that allow every IP protocol and port between specific addresses.",
                "All services on the destination systems are exposed to the permitted sources, not only the ones the business flow needs.",
                "Replace 'permit ip' entries with protocol- and port-specific entries for the required applications.",
                [f"ACL: {name}"] + bindings + _cap([describe(a) for a in any_ip]), section))

        for rid, catalogue, title, sev, impact in (
                ("CISCO-062", ADMIN_SERVICES, "Interface ACL permits administrative services", "Medium",
                 "Administrative interfaces (SSH, Telnet, RDP, SNMP, HTTP/S) are high-value targets for credential attacks and exploitation."),
                ("CISCO-063", CLEARTEXT_SERVICES, "Interface ACL permits clear-text services", "Medium",
                 "Credentials and data for these protocols cross the network unencrypted and can be captured."),
                ("CISCO-064", SENSITIVE_SERVICES, "Interface ACL permits potentially sensitive services", "Low",
                 "File sharing, directory, database and RPC services are common lateral-movement and data-theft paths."),
                ("CISCO-084", UNNECESSARY_SERVICES, "Interface ACL permits legacy diagnostic services", "Low",
                 "Echo, chargen, discard and similar services have no business use and can be abused for amplification or reconnaissance.")):
            hits = []
            broad_source = False
            for a in others:
                labels = services_matching(a, catalogue)
                if labels:
                    hits.append(f"{describe(a)}  => {', '.join(labels[:4])}")
                    broad_source = broad_source or broadest(a.src) < 24
            if hits:
                severity = sev if (broad_source or sev == "Low") else "Low"
                out.append(_f(rid, title, severity, "Network Filtering",
                    f"Traffic ACL {name} explicitly permits these services in {len(hits)} entr{'y' if len(hits) == 1 else 'ies'}"
                    + (" including from ranges larger than /24." if broad_source else " from specific hosts or small networks."),
                    impact,
                    "Confirm each service flow is required; restrict sources to named hosts and prefer encrypted alternatives.",
                    [f"ACL: {name}"] + bindings + _cap(hits), section))

        no_log_deny = [a for a in aces if a.action == "deny" and not a.log]
        no_log_permit = [a for a in aces if a.action == "permit" and not a.log]
        if no_log_deny or no_log_permit:
            out.append(_f("CISCO-065", "Interface ACL entries without logging", "Informational", "Logging",
                f"Traffic ACL {name}: {len(no_log_deny)} of {sum(1 for a in aces if a.action == 'deny')} deny entries and "
                f"{len(no_log_permit)} of {sum(1 for a in aces if a.action == 'permit')} permit entries have no 'log' keyword.",
                "Blocked attempts are not recorded, reducing the ability to detect scanning and policy violations.",
                "Add 'log' to deny entries (and to permits for sensitive flows), rate-limited with 'ip access-list logging interval'.",
                [f"ACL: {name}"] + _cap([f"{a.raw}" for a in no_log_deny], "deny entries"), section))

        last = aces[-1]
        if not catch_all and not (last.action == "deny" and last.any_src and last.any_dst and last.any_service and last.log):
            out.append(_f("CISCO-066", "Interface ACL does not end with an explicit logged deny", "Informational", "Logging",
                f"Traffic ACL {name} relies on the implicit deny; its last entry is '{last.raw}'.",
                "Traffic dropped by the implicit deny is not logged or counted.",
                "Append 'deny ip any any log' as the final entry.",
                [f"ACL: {name}", f"Last entry: {last.raw}"], section))

    # ---- references to ACLs that do not exist ----------------------------------------------
    defined = {n.lower() for n in acls}
    for name, ctx in contexts.items():
        if name.lower() in defined:
            continue
        for context, where, line in ctx["bindings"]:
            if context in ("traffic", "management"):
                out.append(_f("CISCO-014", "ACL binding references an undefined ACL", "Medium", "ACL Analysis",
                    f"'{line}' under {where} references ACL '{name}', which is not defined.",
                    "On most platforms a missing ACL permits all traffic, so the intended restriction is not applied.",
                    "Define the ACL or correct the reference, and confirm the complete running configuration was captured.",
                    [where, line], where.replace(" (shutdown)", "")))
            elif context == "route":
                out.append(_f("CISCO-082", "Route filter references an undefined ACL", "Low", "Routing Security",
                    f"'{line}' under {where} references ACL '{name}', which is not defined.",
                    "A route-map or distribute-list matching an undefined ACL may match everything or nothing, depending on platform behaviour.",
                    "Define the referenced ACL or remove the stale match statement.",
                    [where, line], where))

    # ---- ACLs not referenced anywhere ----------------------------------------------------------
    unused = [n for n, a in acls.items() if a["aces"] and n not in contexts]
    if unused:
        out.append(_f("CISCO-013", "ACLs without an identified reference", "Informational", "ACL Governance",
            f"{len(unused)} ACL(s) are defined but no interface, line, routing, SNMP, NTP, NAT, QoS or crypto reference to them was found.",
            "Unused ACLs add review effort and can be mistakenly re-applied; permissive unused ACLs are a latent risk.",
            "Confirm each ACL is unused (including features not covered by this parser) and remove it through change control.",
            _cap([f"ACL: {n} ({acls[n]['type']}, {len(acls[n]['aces'])} entries)"
                  + (" — contains permit-all" if any(a.is_permit_all or (acls[n]['type'] == 'standard' and a.action == 'permit' and a.any_src) for a in acls[n]['aces']) else "")
                  for n in unused], "ACLs"),
            "access-lists"))
    return out
