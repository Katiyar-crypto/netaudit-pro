"""Palo Alto Networks PAN-OS checks.

Accepts the running configuration XML (Device > Setup > Operations > Export named configuration, or
'show config running' in XML) or 'set' CLI output. XML is converted to set statements with source lines.
Requirements follow Palo Alto's best-practice guidance and the DISA Palo Alto NDM/ALG STIGs (NetAudit's wording).
Panorama-pushed rules are evaluated when present in the exported file.
"""
from __future__ import annotations

import re

from .base import Ctx, Pack, Rule, panos_rules, panos_statements

PANOS = "Palo Alto PAN-OS"


def _missing(text):
    return [(text, None)]


def _rule_hits(ctx, test):
    out = []
    for name, r in panos_rules(ctx).items():
        if r.get("action", [""])[0] != "allow" or r.get("disabled", [""])[0] == "yes":
            continue
        if test(r):
            out.append((f"security rule \"{name}\"" + (f" ({r['_prefix']})" if r["_prefix"] else ""), r["_line"]))
    return out


def _any(r, field):
    return r.get(field, ["any"]) == ["any"] or "any" in r.get(field, [])


def c_mgmt_service(ctx):
    return ctx.find(r"^set deviceconfig system service disable-(telnet|http) no\s*$")


def c_profile(ctx):
    return ctx.find(r'^set (?:\S+ \S+ )?network profiles interface-management-profile (?:"[^"]*"|\S+) (http|telnet|http-ocsp) yes\s*$')


def c_permitted_ip(ctx):
    return [] if ctx.has(r"^set deviceconfig system permitted-ip\s+") else _missing("No permitted IP addresses are set for the management interface")


def c_any_any(ctx):
    return _rule_hits(ctx, lambda r: all(_any(r, f) for f in ("source", "destination", "application", "service")))


def c_app_any(ctx):
    return _rule_hits(ctx, lambda r: _any(r, "application") and not all(_any(r, f) for f in ("source", "destination", "service")))


def c_service_any(ctx):
    return _rule_hits(ctx, lambda r: r.get("service") == ["any"] and not _any(r, "application"))


def c_log(ctx):
    return _rule_hits(ctx, lambda r: r.get("log-end", ["yes"])[0] == "no" or "log-setting" not in r)


def c_profiles(ctx):
    return _rule_hits(ctx, lambda r: "profile-setting" not in r)


def c_snmp(ctx):
    return ctx.find(r"^set deviceconfig system snmp-setting access-setting version v2c\b")


def c_syslog(ctx):
    return [] if ctx.has(r'^set (?:shared |vsys \S+ )?log-settings syslog\s+(?:"[^"]*"|\S+)\s+server\s+') else \
        _missing("No syslog server profile is configured")


def c_ntp(ctx):
    return [] if ctx.has(r"^set deviceconfig system ntp-servers (primary|secondary)-ntp-server ntp-server-address\s+") else \
        _missing("No NTP server is configured")


def c_ntp_auth(ctx):
    servers = ctx.find(r"^set deviceconfig system ntp-servers (primary|secondary)-ntp-server ntp-server-address\s+")
    out = []
    for t, n in servers:
        role = t.split()[4]
        auth = ctx.first(rf"^set deviceconfig system ntp-servers {role} authentication-type (\S+)")
        if not auth or auth.group(1) == "none":
            out.append((f"{role}: authentication-type {auth.group(1) if auth else 'none (default)'}", n))
    return out


def c_banner(ctx):
    return [] if ctx.has(r"^set deviceconfig system login-banner\s+") else _missing("No login banner is configured")


def c_idle(ctx):
    m = ctx.find(r"^set deviceconfig setting management idle-timeout\s+(\d+)")
    if not m:
        return _missing("Management idle timeout is not set (default 60 minutes)")
    return [x for x in m if int(x[0].split()[-1]) == 0 or int(x[0].split()[-1]) > 10]


def c_complexity(ctx):
    if not ctx.has(r"^set mgt-config password-complexity enabled yes\s*$"):
        return _missing("Minimum password complexity is off (password-complexity enabled yes not set)")
    m = ctx.first(r"^set mgt-config password-complexity minimum-length (\d+)")
    return [] if m and int(m.group(1)) >= 12 else [("password-complexity minimum-length below 12", None)]


def c_lockout(ctx):
    return [] if ctx.has(r"^set deviceconfig setting management admin-lockout failed-attempts\s+[1-9]") else \
        _missing("Administrator lockout after failed logins is not configured")


def c_zone_protection(ctx):
    zones, protected = {}, set()
    entry = {re.match(r'^set (?:vsys \S+ )?zone ("[^"]*"|\S+)$', t).group(1).strip('"'): n
             for t, n in ctx.find(r'^set (?:vsys \S+ )?zone ("[^"]*"|\S+)$')}
    zone = re.compile(r'^set (?:vsys \S+ )?zone ("[^"]*"|\S+) network ')
    for t, n in ctx.find(r'^set (?:vsys \S+ )?zone ("[^"]*"|\S+) network (layer3|layer2|virtual-wire)\b'):
        name = zone.match(t).group(1).strip('"')
        zones.setdefault(name, entry.get(name, n))
    for t, _ in ctx.find(r'^set (?:vsys \S+ )?zone ("[^"]*"|\S+) network zone-protection-profile\s+'):
        protected.add(zone.match(t).group(1).strip('"'))
    return [(f"zone {z}: no zone protection profile", n) for z, n in zones.items() if z not in protected]


def c_default_admin(ctx):
    return ctx.find(r"^set mgt-config users admin\b")[:1]


def _rb(ctx: Ctx):
    if not hasattr(ctx, "_rulebase"):
        from ..rulebase import panos as rb_panos
        ctx._rulebase = rb_panos.build(ctx.raw)
    return ctx._rulebase


def c_rb_shadowed(ctx):
    from ..rulebase import shadowed
    return shadowed(_rb(ctx))


def c_rb_correlated(ctx):
    from ..rulebase import correlated
    return correlated(_rb(ctx))


def c_rb_redundant(ctx):
    from ..rulebase import redundant
    return redundant(_rb(ctx))


def c_rb_exposed(ctx):
    from ..rulebase import exposed_services
    return exposed_services(_rb(ctx))


def c_rb_unused(ctx):
    from ..rulebase import panos as rb_panos
    return rb_panos.unused_objects(ctx.raw)


def _rule_cmds(*suffixes, prefix_note=False):
    """Commands for each security rule named in the evidence ('security rule "NAME" (vsys vsys1)')."""
    def build(f):
        out = []
        for e in f.evidence:
            m = re.match(r'security rule "(.+?)"(?: \((.+)\))?', e)
            if not m:
                continue
            base = (f"set {m.group(2)} " if m.group(2) else "set ") + f'rulebase security rules "{m.group(1)}"'
            out += [f"{base} {s}" for s in suffixes]
        return out
    return build


def _doc(ctx: Ctx) -> dict:
    ifaces: dict = {}
    for t, _ in ctx.find(r"^set network interface (ethernet|aggregate-ethernet|vlan|loopback|tunnel) \S+"):
        p = t.split()
        name = p[4]
        if len(p) > 6 and p[5] == "layer3" and p[6] == "units":
            name = p[7]
        row = ifaces.setdefault(name, {"name": name, "description": "", "address": "", "vrf": "", "status": "", "switchport": "", "acl_in": "", "acl_out": ""})
        m = re.search(r"\bip (\S+)$", t)
        if m:
            row["address"] = (row["address"] + " " + m.group(1)).strip()
        m = re.search(r'\binterface-management-profile ("[^"]*"|\S+)$', t)
        if m:
            row["acl_in"] = "mgmt profile " + m.group(1)
        m = re.search(r"\bcomment (.+)$", t)
        if m:
            row["description"] = m.group(1).strip('"')
    users = {}
    for t, _ in ctx.find(r"^set mgt-config users \S+"):
        u = users.setdefault(t.split()[3], {"name": t.split()[3], "privilege": "", "credential": ""})
        m = re.search(r"permissions role-based (\S+)", t)
        if m:
            u["privilege"] = m.group(1)
        if " phash " in t:
            u["credential"] = "hashed"
        if " public-key " in t:
            u["credential"] = (u["credential"] + " + SSH key").strip(" +")
    rules = panos_rules(ctx)
    services = [{"service": t.split()[4], "setting": t} for t, _ in ctx.find(r"^set deviceconfig system service \S+")]
    services.append({"service": "security rules", "setting": f"{len(rules)} rules, {sum(1 for r in rules.values() if r.get('disabled', [''])[0] == 'yes')} disabled"})
    return {"interfaces": list(ifaces.values()), "users": list(users.values()), "services": services}


def _facts(text: str) -> dict:
    out = {}
    m = re.search(r"(?im)^\s*sw-version:\s*(\S+)", text)
    if m:
        out["os_version"] = m.group(1)
    else:
        m = re.search(r'<config\b[^>]*\bdetail-version="([^"]+)"', text) or re.search(r'<config\b[^>]*\bversion="([^"]+)"', text)
        if m:
            out["os_version"] = m.group(1)
            out["os_version_note"] = "release from the configuration file; the hotfix level is not recorded there"
    for key, pattern in (("model", r"(?im)^\s*model:\s*(\S+)"), ("serial_number", r"(?im)^\s*serial:\s*(\S+)")):
        m = re.search(pattern, text)
        if m:
            out[key] = m.group(1)
    m = re.search(r"<hostname>([^<]+)</hostname>", text)
    if m:
        out["hostname"] = m.group(1)
    return out


RULES = [
    Rule("PANOS-001", "Telnet or HTTP enabled on the management interface", "High", "Management Access", "PANOS-MGMT-001",
         "{n} clear-text management service(s) are enabled on the management interface.", "Administrator credentials and sessions can be intercepted.",
         "Disable Telnet and HTTP on the management interface; use SSH and HTTPS.", c_mgmt_service,
         fix=("Disable clear-text management.", ["set deviceconfig system service disable-telnet yes", "set deviceconfig system service disable-http yes"], False, None)),
    Rule("PANOS-002", "Interface management profile allows Telnet or HTTP", "High", "Management Access", "PANOS-MGMT-002",
         "{n} interface management profile setting(s) allow Telnet or HTTP.", "Data-plane interfaces using the profile accept clear-text management.",
         "Remove HTTP and Telnet from interface management profiles; prefer none on untrusted interfaces.", c_profile,
         fix=("Disable clear-text protocols in management profiles.",
              lambda f: [re.sub(r" yes$", " no", e) for e in f.evidence if e.startswith("set ")], False, None)),
    Rule("PANOS-003", "Management interface access not restricted to permitted IPs", "High", "Management Access", "PANOS-MGMT-003",
         "No permitted IP addresses are configured for the management interface.", "Anyone who can reach the management interface can attempt to log in.",
         "Set 'deviceconfig system permitted-ip' to the management hosts or subnets.", c_permitted_ip,
         fix=("Restrict management access.", ["set deviceconfig system permitted-ip <MGMT-SUBNET>"], True, "Include your own address before committing.")),
    Rule("PANOS-004", "Allow rule with any source, destination, application and service", "High", "Firewall Policy", "PANOS-POL-001",
         "{n} allow rule(s) match any source, destination, application and service.", "Traffic matching these rules is not restricted.",
         "Limit each rule to the required zones, addresses, applications and services.", c_any_any, applies=r"security|<security>",
         fix=("Narrow the rule.", _rule_cmds("from <SOURCE-ZONE>", "to <DESTINATION-ZONE>", "source <SOURCE-ADDRESS>", "destination <DESTINATION-ADDRESS>",
                                             "application <APP-ID>", "service application-default"), True,
              "Use the rule's traffic log and Policy Optimizer to find what it really carries before narrowing it.")),
    Rule("PANOS-005", "Allow rule with application any", "Medium", "Firewall Policy", "PANOS-POL-002",
         "{n} allow rule(s) permit any application.", "Any application, including tunnelling and evasive ones, can use the allowed path.",
         "Specify the required App-IDs instead of 'any'.", c_app_any, applies=r"security|<security>",
         fix=("Specify applications.", _rule_cmds("application [ <APP-ID-1> <APP-ID-2> ]"), True,
              "Policy Optimizer > Rules with unused applications lists the App-IDs seen on this rule.")),
    Rule("PANOS-006", "Allow rule with service any", "Low", "Firewall Policy", "PANOS-POL-003",
         "{n} allow rule(s) with specific applications use service 'any'.", "Applications are allowed on non-standard ports, which helps evasion.",
         "Use 'application-default' or explicit service ports.", c_service_any, applies=r"security|<security>",
         fix=("Use application-default.", lambda f: [f"set rulebase security rules {re.search(chr(34) + '(.+?)' + chr(34), e).group(1)} service application-default"
                                                     for e in f.evidence if '"' in e], False, None)),
    Rule("PANOS-007", "Allow rule without log forwarding or end-of-session logging", "Low", "Logging", "PANOS-LOG-001",
         "{n} allow rule(s) disable end-of-session logging or forward no logs.", "Allowed connections are not recorded centrally.",
         "Enable log at session end and attach a log forwarding profile.", c_log, applies=r"security|<security>",
         fix=("Log and forward sessions.", _rule_cmds("log-end yes", "log-setting <LOG-FORWARDING-PROFILE>"), False, None)),
    Rule("PANOS-008", "Allow rule without security profiles", "Medium", "Threat Prevention", "PANOS-TP-001",
         "{n} allow rule(s) have no security profile or profile group.", "Allowed traffic is not inspected for threats, malware or malicious URLs.",
         "Attach a security profile group (antivirus, vulnerability, anti-spyware, URL filtering, file blocking, WildFire).", c_profiles,
         applies=r"security|<security>",
         fix=("Attach security profiles.", _rule_cmds("profile-setting group <SECURITY-PROFILE-GROUP>"), False,
              "Start blocking profiles in alert mode on busy rules if false positives are a concern.")),
    Rule("PANOS-009", "SNMPv2c enabled", "Medium", "SNMP", "PANOS-SNMP-001", "SNMP v2c with a community string is configured.",
         "Community strings travel in clear text.", "Use SNMPv3 with authentication and privacy.", c_snmp,
         fix=("Move to SNMPv3.", ["delete deviceconfig system snmp-setting access-setting version v2c",
                                  "set deviceconfig system snmp-setting access-setting version v3 views <VIEW> view <VIEW> oid 1.3.6.1 option include",
                                  "set deviceconfig system snmp-setting access-setting version v3 users <USER> view <VIEW> authpwd <AUTH-PASS> privpwd <PRIV-PASS>"],
              False, "Update the monitoring system at the same time.")),
    Rule("PANOS-010", "No syslog server profile", "Medium", "Logging", "PANOS-LOG-002", "No syslog server profile is configured.",
         "Logs are not sent to a central collector (unless Panorama or Cortex is used).", "Configure a syslog server profile and forward system, config and traffic logs.",
         c_syslog, implementation="partial",
         fix=("Send logs to syslog.", ["set shared log-settings syslog <PROFILE> server <NAME> server <SYSLOG-IP> transport UDP port 514 facility LOG_USER",
                                       "set shared log-settings system match-list <NAME> send-syslog <PROFILE>",
                                       "set shared log-settings config match-list <NAME> send-syslog <PROFILE>"], False, None)),
    Rule("PANOS-011", "No NTP server configured", "Low", "Time", "PANOS-TIME-001", "No NTP server is configured.",
         "Inaccurate clocks make log correlation unreliable.", "Configure primary and secondary NTP servers.", c_ntp,
         fix=("Configure NTP.", ["set deviceconfig system ntp-servers primary-ntp-server ntp-server-address <NTP-IP-1>",
                                 "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address <NTP-IP-2>"], False, None)),
    Rule("PANOS-012", "NTP sources not authenticated", "Low", "Time", "PANOS-TIME-002", "{n} NTP server(s) use no authentication.",
         "A spoofed time source can shift the clock.", "Use symmetric-key (SHA-1 or better) authentication for NTP servers.", c_ntp_auth, applies=r"ntp-server",
         fix=("Authenticate NTP.", ["set deviceconfig system ntp-servers primary-ntp-server authentication-type symmetric-key key-id 1 algorithm sha1 authentication-key <NTP-KEY>",
                                    "set deviceconfig system ntp-servers secondary-ntp-server authentication-type symmetric-key key-id 1 algorithm sha1 authentication-key <NTP-KEY>"], False, None)),
    Rule("PANOS-013", "No login banner", "Low", "Administration", "PANOS-ADM-001", "No login banner is configured.",
         "Users are not warned that access is restricted and monitored.", "Configure a login banner with the approved notice.", c_banner,
         fix=("Add a login banner.", ['set deviceconfig system login-banner "<APPROVED-NOTICE-TEXT>"'], False, None)),
    Rule("PANOS-014", "Management idle timeout missing or above 10 minutes", "Medium", "Administration", "PANOS-ADM-002",
         "The management idle timeout is not 10 minutes or less.", "Unattended sessions stay open and can be used by someone else.",
         "Set the management idle timeout to 10 minutes or less.", c_idle,
         fix=("Shorten the idle timeout.", ["set deviceconfig setting management idle-timeout 10"], False, None)),
    Rule("PANOS-015", "Password complexity not enforced", "Medium", "Authentication", "PANOS-AUTH-001",
         "Minimum password complexity is not enabled or allows fewer than 12 characters.", "Weak local passwords are accepted.",
         "Enable password complexity with a minimum length of 12 or more.", c_complexity,
         fix=("Enforce password complexity.", ["set mgt-config password-complexity enabled yes", "set mgt-config password-complexity minimum-length 15",
                                               "set mgt-config password-complexity minimum-uppercase-letters 1", "set mgt-config password-complexity minimum-numeric-letters 1",
                                               "set mgt-config password-complexity minimum-special-characters 1"], False, None)),
    Rule("PANOS-016", "No administrator lockout after failed logins", "Low", "Authentication", "PANOS-AUTH-002",
         "Administrator accounts are not locked after failed login attempts.", "Passwords can be guessed without limit.",
         "Set failed attempts (e.g. 5) and a lockout time.", c_lockout,
         fix=("Lock out after failed logins.", ["set deviceconfig setting management admin-lockout failed-attempts 5 lockout-time 15"], False, None)),
    Rule("PANOS-017", "Zone without a zone protection profile", "Low", "Threat Prevention", "PANOS-TP-002",
         "{n} zone(s) have no zone protection profile.", "Floods, reconnaissance and packet-based attacks are not limited at the zone.",
         "Attach a zone protection profile, at least to internet-facing zones.", c_zone_protection, applies=r"\bzone\b|<zone>", implementation="partial",
         fix=("Attach zone protection.", lambda f: [f"set zone {e.split()[1].rstrip(':')} network zone-protection-profile <ZONE-PROTECTION-PROFILE>"
                                                    for e in f.evidence if e.startswith("zone ")], False, "Tune flood thresholds to the zone's normal traffic first.")),
    Rule("PANOS-018", "Default 'admin' account present", "Medium", "Authentication", "PANOS-AUTH-003",
         "The default 'admin' account exists.", "A well-known account name is a common brute-force target and is not attributable to a person.",
         "Create named administrator accounts, then delete or disable 'admin'.", c_default_admin,
         fix=("Remove the default admin.", ["set mgt-config users <NAMED-ADMIN> permissions role-based superuser yes",
                                            "set mgt-config users <NAMED-ADMIN> password", "delete mgt-config users admin"], True, "Log in with the new account before deleting admin.")),
    # ---- rule-base analysis (app/rulebase): coverage decided on address and port ranges, not object names
    Rule("PANOS-019", "Security rules never applied: covered by an earlier rule with the opposite action", "Medium", "Firewall Policy",
         "PANOS-POL-005", "{n} security rule(s) are fully matched by an earlier rule with the opposite action, so their own action never applies.",
         "Traffic the rule was written to allow is blocked, or traffic it was written to block is allowed.",
         "Decide which action is intended, then move the rule above the covering rule or delete it.", c_rb_shadowed,
         applies=r"security|<security>",
         fix=("Reorder or delete each rule that can never match.", ['move rulebase security rules "<RULE>" before "<COVERING-RULE>"',
              'delete rulebase security rules "<RULE>"'], True, "Moving an allow above a deny opens the traffic the deny blocked.")),
    Rule("PANOS-020", "Redundant security rules", "Low", "Firewall Policy", "PANOS-POL-006",
         "{n} security rule(s) are fully matched by an earlier rule with the same action and can be removed.",
         "Redundant rules make the rule base longer and harder to review.", "Delete redundant rules after checking their hit counts.",
         c_rb_redundant, applies=r"security|<security>",
         fix=("Delete redundant rules.", ['delete rulebase security rules "<RULE>"'], False, "Check the rule's hit count (Policy Optimizer) first.")),
    Rule("PANOS-021", "Allow rule opens clear-text or administrative services from any source", "Medium", "Firewall Policy", "PANOS-POL-007",
         "{n} allow rule(s) open clear-text or remote administration services, by port or App-ID, to any source address.",
         "Credentials and data cross the network unencrypted, and administration services are exposed to every source.",
         "Limit the source addresses, and replace clear-text applications with encrypted ones.", c_rb_exposed, applies=r"security|<security>",
         fix=("Restrict the source.", ['set rulebase security rules "<RULE>" source [ <ALLOWED-SOURCES> ]'], True,
              "Check the traffic log for the sources that really use the rule.")),
    Rule("PANOS-022", "Address or service objects not referenced", "Informational", "Object Hygiene", "PANOS-OBJ-001",
         "{n} address, address-group, service or service-group object(s) are not referenced anywhere.",
         "Unused objects clutter the configuration and can be attached to a rule by mistake later.", "Delete objects nothing references.",
         c_rb_unused, applies=r"address|service", implementation="partial",
         fix=("Delete unused objects.", lambda f: [f"delete {e}" for e in f.evidence], False,
              "Panorama-pushed rules and shared objects used by other devices are not visible in a single firewall's file.")),
    # ---- added in v2.5 from the firewall anomaly literature (docs/RESEARCH.md)
    Rule("PANOS-023", "Security rules overlap with opposite actions (correlation)", "Low", "Firewall Policy", "PANOS-POL-009",
         "{n} security rule(s) partly overlap an earlier rule with the opposite action, so the rule order decides the overlapping traffic.",
         "The outcome for the overlapping traffic depends on rule order rather than an explicit decision, and reordering changes it.",
         "For each pair, decide the intended action for the overlap and add a narrower rule above both that states it.",
         c_rb_correlated, applies=r"security|<security>",
         fix=("Make the order explicit.", ['set rulebase security rules "<NARROWER-RULE>" ...', 'move rulebase security rules "<NARROWER-RULE>" before "<EARLIER-RULE>"'],
              True, "Moving a rule changes which action applies to the overlapping traffic. Decide the intended action first.")),
]

PACK = Pack(vendor=PANOS, family="paloalto-panos", prefix="PANOS", os_name="PAN-OS", rules=RULES,
            context=lambda raw: Ctx(raw, panos_statements(raw)), facts=_facts, document=_doc, comment="#",
            script_open=["configure"], script_close=["validate full", "commit"],
            collection="running-config.xml (Device > Setup > Operations > Export) or 'show config running', plus 'show system info' for the exact version")
