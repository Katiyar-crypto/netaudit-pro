"""Cisco ASA (ASA Software 9.x) checks.

Sources for the requirements (NetAudit's own wording): Cisco ASA hardening guide, DISA Cisco ASA NDM and
firewall STIGs, and common audit practice. Each check reads 'show running-config' output.
"""
from __future__ import annotations

import re

from ..parser import CISCO_ASA
from .base import Ctx, Pack, Rule, child, names_from

MISSING = None


def _missing(text: str):
    return [(text, MISSING)]


def _sec0(ctx: Ctx) -> list[str]:
    """nameif of interfaces with security-level 0 (usually internet-facing)."""
    out = []
    for (h, _), kids in ctx.blocks(r"^interface\s+\S+"):
        name = child(kids, r"^nameif\s+(\S+)")
        level = child(kids, r"^security-level\s+(\d+)")
        if name and level and level[0].split()[-1] == "0":
            out.append(name[0].split()[1])
    return out


def _mgmt(ctx: Ctx, proto: str):
    return ctx.find(rf"^{proto}\s+(?!timeout|version|key-exchange|cipher|server|stricthostkeycheck|scopy|stack|redirect|"
                    rf"authentication|idle|session|server-|nat|http|copy)(\S+\s+\S+\s+\S+|\S*:\S*\s+\S+)\s*$")


def c_telnet(ctx):
    return _mgmt(ctx, "telnet")


def c_any_mgmt(ctx):
    return [(t, n) for t, n in _mgmt(ctx, "ssh") + _mgmt(ctx, "http")
            if re.match(r"^(ssh|http)\s+(0\.0\.0\.0\s+0\.0\.0\.0|0\s+0|::/0|any)\s", t, re.I)]


def c_outside_mgmt(ctx):
    sec0 = set(_sec0(ctx))
    return [(t, n) for t, n in _mgmt(ctx, "ssh") + _mgmt(ctx, "http") + _mgmt(ctx, "telnet") if t.split()[-1] in sec0]


def c_sshv1(ctx):
    return ctx.find(r"^ssh version 1(\s+2)?\s*$")             # 'ssh version 1 2' allows both


def c_snmp_community(ctx):
    return ctx.find(r"^snmp-server community\s+") + ctx.find(r"^snmp-server host\s+.*\b(community|version (1|2c))\b")


def c_snmp_noauth(ctx):
    return ctx.find(r"^snmp-server group\s+\S+\s+v3\s+noauth\b")


def c_logging(ctx):
    return [] if ctx.has(r"^logging enable\s*$") else _missing("logging enable is not configured")


def c_syslog(ctx):
    return [] if ctx.has(r"^logging host\s+") else _missing("No 'logging host' syslog destination is configured")


def c_ntp(ctx):
    return [] if ctx.has(r"^ntp server\s+") else _missing("No 'ntp server' is configured")


def c_ntp_auth(ctx):
    servers = ctx.find(r"^ntp server\s+")
    if not servers:
        return []
    out = [] if ctx.has(r"^ntp authenticate\s*$") else [("ntp authenticate is not configured", None)]
    return out + [(t, n) for t, n in servers if not re.search(r"\bkey\s+\d+", t)]


def c_aaa_server(ctx):
    groups = set(ctx.values(r"^aaa-server\s+(\S+)\s+protocol\s+(?:tacacs\+|radius|ldap|kerberos)"))
    auth = ctx.find(r"^aaa authentication (ssh|http|telnet|serial|enable) console\s+")
    if not auth:
        return _missing("No 'aaa authentication ssh console' is configured; SSH and ASDM logins are not tied to AAA")
    return [(t, n) for t, n in auth if not set(t.split()[4:5]) & groups]


def c_enable(ctx):
    return [] if ctx.has(r"^enable password\s+\S+") else _missing("Enable secret not configured (the default is blank)")


def c_banner(ctx):
    return [] if ctx.has(r"^banner\s+(login|motd|asdm)\s+") else _missing("No login, MOTD or ASDM banner is configured")


def c_timeouts(ctx):
    out = []
    m = ctx.find(r"^console timeout\s+(\d+)")
    if not m:
        out.append(("console timeout is not set (default 0 = never)", None))
    elif int(m[0][0].split()[-1]) in (0,) or int(m[0][0].split()[-1]) > 10:
        out.append(m[0])
    for pattern in (r"^ssh timeout\s+(\d+)", r"^http server idle-timeout\s+(\d+)"):
        for t, n in ctx.find(pattern):
            if int(t.split()[-1]) > 10:
                out.append((t, n))
    return out


def c_acl_any(ctx):
    return ctx.find(r"^access-list\s+\S+\s+(?:line\s+\d+\s+)?extended\s+permit\s+ip\s+any[46]?\s+any[46]?(\s|$)")


def c_tls(ctx):
    return (ctx.find(r"^ssl server-version\s+(sslv3|tlsv1|tlsv1\.1)\s*$") +
            ctx.find(r"^ssl cipher\s+(sslv3|tlsv1|tlsv1\.1|tlsv1\.2|dtlsv1)\s+(low|medium|all)\b") +
            ctx.find(r"^ssl cipher\s+(sslv3|tlsv1|tlsv1\.1)\s+(?!custom)\S+"))


def c_crypto(ctx):
    weak = []
    for (h, n), kids in ctx.blocks(r"^crypto ikev[12] policy\s+\d+"):
        for t, ln in kids:
            if re.match(r"^(encryption\s+.*\b(des|3des)\b|hash\s+(md5|sha)\s*$|integrity\s+.*\b(md5|sha)\b(?!\d)|group\s+.*\b(1|2|5)\b|prf\s+.*\b(md5|sha)\b(?!\d))", t, re.I):
                weak.append((f"{h}: {t}", ln))
    weak += ctx.find(r"^crypto ipsec ikev1 transform-set\s+\S+\s+.*\b(esp-des|esp-3des|esp-md5-hmac|esp-null)\b")
    for (h, n), kids in ctx.blocks(r"^crypto ipsec ikev2 ipsec-proposal\s+\S+"):
        for t, ln in kids:
            if re.search(r"protocol esp (encryption .*\b(des|3des|null)\b|integrity .*\bmd5\b)", t, re.I):
                weak.append((f"{h}: {t}", ln))
    return weak


def c_threat(ctx):
    return ctx.find(r"^no threat-detection basic-threat\s*$")


def c_urpf(ctx):
    verified = set(ctx.values(r"^ip verify reverse-path interface\s+(\S+)"))
    return [(f"interface nameif {x}: no 'ip verify reverse-path interface {x}'", None) for x in _sec0(ctx) if x not in verified]


def c_failover(ctx):
    if not ctx.has(r"^failover lan unit\s+") and not ctx.has(r"^failover\s*$"):
        return []
    return [] if ctx.has(r"^failover (key|ipsec pre-shared-key)\s+") else _missing("Failover is configured without 'failover key' or 'failover ipsec pre-shared-key'")


def c_icmp(ctx):
    sec0 = set(_sec0(ctx))
    return [(t, n) for t, n in ctx.find(r"^icmp permit any\s+\S+\s*$") if t.split()[-1] in sec0]


def c_master_key(ctx):
    if not ctx.has(r"(pre-shared-key|^\s*key\s+\S+|ikev[12] .*-authentication pre-shared-key)"):
        return []
    return [] if ctx.has(r"^password encryption aes\s*$") else _missing("Stored keys are not AES-encrypted with a master passphrase")


def c_password_policy(ctx):
    m = ctx.find(r"^password-policy minimum-length\s+(\d+)")
    if not m:
        return _missing("No 'password-policy minimum-length' is configured")
    return [x for x in m if int(x[0].split()[-1]) < 12]


def c_console_timeout(ctx):
    m = ctx.first(r"^console\s+timeout\s+(\d+)")
    if m and int(m.group(1)) > 0:
        return []
    return [("console timeout 0 (no timeout)" if m else "console timeout: not configured (default 0, no timeout)", None)]


def c_proxy_arp(ctx):
    off = set(ctx.values(r"^sysopt\s+noproxyarp\s+(\S+)"))
    return [(f"nameif {n}: proxy ARP enabled (no 'sysopt noproxyarp {n}')", None) for n in _sec0(ctx) if n not in off]


def c_scanning(ctx):
    return [] if ctx.has(r"^threat-detection\s+scanning-threat\b") else [("threat-detection scanning-threat: not configured", None)]


_EXT_ACL = r"^\s*access-list\s+\S+\s+(line\s+\d+\s+)?extended\s"


def _rb(ctx: Ctx):
    if not hasattr(ctx, "_rulebase"):
        from ..rulebase import asa as rb_asa
        ctx._rulebase = rb_asa.build(ctx.raw)
    return ctx._rulebase


def c_rb_shadowed(ctx):
    from ..rulebase import shadowed
    return shadowed(_rb(ctx))


def c_rb_redundant(ctx):
    from ..rulebase import redundant
    return redundant(_rb(ctx))


def c_rb_exposed(ctx):
    from ..rulebase import exposed_services
    return exposed_services(_rb(ctx))


def c_rb_open_dst(ctx):
    from ..rulebase import open_destination
    return open_destination(_rb(ctx))


def c_rb_correlated(ctx):
    from ..rulebase import correlated
    return correlated(_rb(ctx))


def c_rb_unused(ctx):
    from ..rulebase import asa as rb_asa
    return rb_asa.unused_objects(ctx.raw)


def _doc(ctx: Ctx) -> dict:
    interfaces = []
    for (h, n), kids in ctx.blocks(r"^interface\s+\S+"):
        get = lambda p: (child(kids, p) or ("", None))[0]
        interfaces.append({"name": h.split(None, 1)[1], "description": get(r"^description\s").partition(" ")[2],
                           "address": " ".join(get(r"^ip address\s").split()[2:4]), "vrf": get(r"^nameif\s").partition(" ")[2],
                           "status": "shutdown" if child(kids, r"^shutdown\s*$") else "up",
                           "switchport": "security-level " + get(r"^security-level\s").partition(" ")[2] if get(r"^security-level\s") else "",
                           "acl_in": ", ".join(re.findall(r"^access-group\s+(\S+)\s+in\s+interface\s+" + re.escape(get(r"^nameif\s").partition(" ")[2] or "~") + r"\b",
                                                          ctx.raw, re.M)), "acl_out": ""})
    users = [{"name": m.group(1), "privilege": (re.search(r"privilege\s+(\d+)", t) or [None, "2"])[1],
              "credential": "hashed (" + ("pbkdf2" if "pbkdf2" in t else "encrypted" if "encrypted" in t else "stored") + ")"}
             for t, _ in ctx.find(r"^username\s+\S+") for m in [re.match(r"^username\s+(\S+)", t)]]
    services = [{"service": t.split()[0].upper(), "setting": t} for t, _ in _mgmt(ctx, "ssh") + _mgmt(ctx, "http") + _mgmt(ctx, "telnet")]
    acls = {}
    for t, _ in ctx.find(r"^access-list\s+\S+\s"):
        acls.setdefault(t.split()[1], 0)
        acls[t.split()[1]] += 1
    applied = {m.group(1): m.group(2) for m in re.finditer(r"(?m)^access-group\s+(\S+)\s+(?:in|out)\s+interface\s+(\S+)", ctx.raw)}
    return {"interfaces": interfaces, "users": users, "services": services,
            "acls": [{"name": k, "type": "extended", "entries": v, "applied_to": applied.get(k, "")} for k, v in acls.items()],
            "aaa_servers": [{"type": m.group(2), "server": m.group(1), "address": ""} for m in re.finditer(r"(?m)^aaa-server\s+(\S+)\s+protocol\s+(\S+)", ctx.raw)]}


def _facts(text: str) -> dict:
    out = {}
    for key, pattern in (("os_version", r"(?im)^:?\s*ASA Version\s+(\S+)"), ("model", r"(?im)^\s*Hardware:\s+(\S+?),"),
                         ("serial_number", r"(?im)^\s*Serial Number:\s*(\S+)")):
        m = re.search(pattern, text)
        if m:
            out[key] = m.group(1)
    return out


def _mgmt_lines(f):
    return [f"no {e}" for e in f.evidence if re.match(r"^(ssh|http|telnet)\s+\S+\s+\S+\s+\S+$", e)]


RULES = [
    Rule("ASA-001", "Telnet management access permitted", "High", "Management Access", "ASA-MGMT-001",
         "{n} 'telnet' management access line(s) are configured.", "Telnet sends administrator credentials and sessions in clear text.",
         "Remove the telnet lines and manage the firewall over SSH from the management network only.", c_telnet,
         fix=("Remove Telnet management access.", _mgmt_lines, True, "Make sure SSH access works before removing Telnet.")),
    Rule("ASA-002", "SSH or ASDM management allowed from any address", "High", "Management Access", "ASA-MGMT-002",
         "{n} management access line(s) allow SSH or ASDM from any source address.",
         "Anyone who can reach the interface can attempt to log in to the firewall.",
         "Limit 'ssh' and 'http' management lines to the management hosts or subnet.", c_any_mgmt,
         fix=("Restrict management access to the management subnet.",
              lambda f: [x for e in f.evidence if re.match(r"^(ssh|http)\s", e) for x in
                         (f"no {e}", f"{e.split()[0]} <MGMT-SUBNET> <MGMT-MASK> {e.split()[-1]}")], True, "Add the new line before removing the old one.")),
    Rule("ASA-003", "Management access enabled on a security-level 0 interface", "Medium", "Management Access", "ASA-MGMT-003",
         "{n} management line(s) accept SSH, ASDM or Telnet on an interface with security-level 0 (normally internet-facing).",
         "Exposes the management plane to untrusted networks.",
         "Manage the firewall from an inside or dedicated management interface; use VPN for remote administration.", c_outside_mgmt,
         applies=r"^\s*security-level\s+0\b", fix=("Move management to a trusted interface.", _mgmt_lines, True, None)),
    Rule("ASA-004", "SSH version 1 allowed", "High", "Management Access", "ASA-MGMT-004",
         "SSH version 1 is enabled.", "SSHv1 has known cryptographic weaknesses that allow session hijacking.",
         "Allow only SSH version 2.", c_sshv1, fix=("Allow only SSHv2.", ["ssh version 2"], False, None)),
    Rule("ASA-005", "SNMPv1/v2c community strings configured", "Medium", "SNMP", "ASA-SNMP-001",
         "{n} SNMP community or v1/v2c host statement(s) are configured.",
         "Community strings travel in clear text and give read access to device information.",
         "Use SNMPv3 with authentication and privacy (priv) and remove community strings.", c_snmp_community,
         fix=("Replace SNMP communities with SNMPv3.", ["no snmp-server community <COMMUNITY>",
              "snmp-server group <GROUP> v3 priv", "snmp-server user <USER> <GROUP> v3 auth sha256 <AUTH-PASS> priv aes 256 <PRIV-PASS>"], False, None)),
    Rule("ASA-006", "SNMPv3 group without authentication", "Medium", "SNMP", "ASA-SNMP-002",
         "{n} SNMPv3 group(s) use noauth.", "SNMP requests are accepted without authentication.",
         "Use 'priv' security level for every SNMPv3 group.", c_snmp_noauth, applies=r"^\s*snmp-server\s+group\b",
         fix=("Require authentication and privacy.", lambda f: [x for e in f.evidence if e.startswith("snmp-server group")
              for x in (f"no {e}", e.replace(" noauth", " priv"))], False, "Re-create the group's users with SHA authentication and AES privacy.")),
    Rule("ASA-007", "Logging disabled", "High", "Logging", "ASA-LOG-001",
         "'logging enable' is not configured.", "Security events, ACL denies and administrator actions are not recorded.",
         "Enable logging and send it to a central syslog server.", c_logging, fix=("Enable logging.", ["logging enable", "logging timestamp"], False, None)),
    Rule("ASA-008", "No remote syslog server", "Medium", "Logging", "ASA-LOG-002",
         "No syslog destination is configured.", "Logs stay only in the local buffer and are lost on reboot or tampering.",
         "Send logs to at least one central syslog server ('logging host').", c_syslog,
         fix=("Send logs to a syslog server.", ["logging host <IF-NAME> <SYSLOG-IP>", "logging trap informational"], False, None)),
    Rule("ASA-009", "No NTP server configured", "Low", "Time", "ASA-TIME-001",
         "No NTP server is configured.", "Inaccurate clocks make log correlation and certificate validation unreliable.",
         "Configure at least two NTP servers.", c_ntp, fix=("Configure NTP.", ["ntp server <NTP-IP-1>", "ntp server <NTP-IP-2>"], False, None)),
    Rule("ASA-010", "NTP sources not authenticated", "Low", "Time", "ASA-TIME-002",
         "NTP authentication is incomplete ({n} item(s)).", "A spoofed time source can shift the clock and disturb logs and certificate checks.",
         "Enable 'ntp authenticate' with a trusted key and use the key on every server.", c_ntp_auth, applies=r"^\s*ntp\s+server\b",
         fix=("Authenticate NTP.", ["ntp authentication-key 1 sha256 <NTP-KEY>", "ntp trusted-key 1", "ntp authenticate",
                                    "ntp server <NTP-IP> key 1"], False, None)),
    Rule("ASA-011", "Administrator logins not using a central AAA server", "Medium", "Authentication", "ASA-AUTH-001",
         "{n} administrative login method(s) are not tied to a TACACS+/RADIUS server group.",
         "Accounts are managed per device, without central control, accounting or quick revocation.",
         "Authenticate SSH, ASDM, console and enable through a TACACS+ or RADIUS group with LOCAL as fallback.", c_aaa_server,
         fix=("Use central AAA for management logins.", ["aaa-server <GROUP> protocol tacacs+", "aaa-server <GROUP> (<IF>) host <SERVER-IP>",
              "aaa authentication ssh console <GROUP> LOCAL", "aaa authentication http console <GROUP> LOCAL"], True, "Test a login in a second session first.")),
    Rule("ASA-012", "No enable password", "High", "Authentication", "ASA-AUTH-002",
         "No enable password is configured.", "Privileged EXEC may be reachable without a password.",
         "Set a strong enable password.", c_enable, fix=("Set the enable password.", ["enable password <NEW-STRONG-SECRET>"], False, None)),
    Rule("ASA-013", "Weak or missing password policy", "Low", "Authentication", "ASA-AUTH-003",
         "The local password policy is missing or allows passwords shorter than 12 characters.", "Short local passwords are easier to guess.",
         "Set 'password-policy minimum-length 12' or more, with complexity rules.", c_password_policy,
         fix=("Set a password policy.", ["password-policy minimum-length 15", "password-policy minimum-uppercase 1",
              "password-policy minimum-lowercase 1", "password-policy minimum-numeric 1", "password-policy minimum-special 1"], False, None)),
    Rule("ASA-014", "No login banner", "Low", "Administration", "ASA-ADM-001",
         "No login, MOTD or ASDM banner is configured.", "Users are not warned that access is restricted and monitored, which can weaken legal action.",
         "Configure a login banner with the organisation's approved notice.", c_banner,
         fix=("Add a login banner.", ["banner login <APPROVED-NOTICE-TEXT>"], False, None)),
    Rule("ASA-015", "Management session idle timeout too long", "Medium", "Administration", "ASA-ADM-002",
         "{n} management idle timeout setting(s) exceed 10 minutes or never expire.", "Unattended sessions can be used by someone else.",
         "Set console, SSH and ASDM idle timeouts to 10 minutes or less.", c_timeouts,
         fix=("Shorten idle timeouts.", ["console timeout 10", "ssh timeout 10", "http server idle-timeout 10"], False, None)),
    Rule("ASA-016", "Access list permits any IP traffic between any hosts", "High", "Access Control", "ASA-ACL-001",
         "{n} ACL entr(ies) permit ip any any.", "The firewall does not restrict traffic where these ACLs are applied.",
         "Replace permit ip any any with entries for the required sources, destinations and services.", c_acl_any,
         applies=r"^\s*access-list\s",
         fix=("Replace the permit-any entry with required traffic only.", lambda f: [x for e in f.evidence if e.startswith("access-list")
              for x in (f"access-list {e.split()[1]} line 1 extended permit tcp <SOURCE> <MASK> <DESTINATION> <MASK> eq <PORT>", f"no {e}")], True,
              "Collect hit counts ('show access-list') and agree the required flows first; removing the entry stops all other traffic.")),
    Rule("ASA-017", "Weak SSL/TLS versions or ciphers for ASDM and VPN", "Medium", "Cryptography", "ASA-CRYPTO-001",
         "{n} SSL/TLS setting(s) allow old protocol versions or weak cipher levels.", "Sessions may be downgraded and decrypted.",
         "Allow TLS 1.2 or later with high or custom strong ciphers.", c_tls,
         fix=("Restrict TLS.", ["ssl server-version tlsv1.2", "ssl cipher tlsv1.2 high"], False, "Check AnyConnect client versions first.")),
    Rule("ASA-018", "Weak IKE or IPsec algorithms", "Medium", "Cryptography", "ASA-CRYPTO-002",
         "{n} IKE/IPsec setting(s) use DES, 3DES, MD5, SHA-1 or Diffie-Hellman group 1, 2 or 5.",
         "VPN traffic and keys may be decrypted or forged.", "Use AES-GCM or AES-256, SHA-256 or better, and DH group 14, 19, 20 or 21.",
         c_crypto, applies=r"^\s*crypto\s+(ikev[12]|ipsec)\b",
         fix=("Use strong VPN algorithms.", ["crypto ikev2 policy 10", " encryption aes-gcm-256", " integrity null", " group 20",
                                             " prf sha384"], True, "Coordinate with the VPN peers; mismatches drop tunnels.")),
    Rule("ASA-019", "Basic threat detection disabled", "Low", "Threat Protection", "ASA-TP-001",
         "Basic threat detection is disabled.", "Scanning and flooding activity is not detected or logged by the firewall.",
         "Re-enable basic threat detection.", c_threat, fix=("Enable threat detection.", ["threat-detection basic-threat"], False, None)),
    Rule("ASA-020", "No anti-spoofing on internet-facing interfaces", "Low", "Threat Protection", "ASA-TP-002",
         "{n} security-level 0 interface(s) have no uRPF check.", "Packets with spoofed source addresses are accepted.",
         "Enable 'ip verify reverse-path interface <name>' on internet-facing interfaces.", c_urpf, applies=r"^\s*security-level\s+0\b",
         implementation="partial",
         fix=("Enable uRPF on untrusted interfaces.", lambda f: [f"ip verify reverse-path interface {x}" for x in names_from(f, r"nameif (\S+):")], False,
              "Asymmetric routing can drop legitimate traffic; check routing first.")),
    Rule("ASA-021", "Failover traffic not encrypted", "Medium", "High Availability", "ASA-HA-001",
         "Failover is configured without an encryption key.", "Failover and state links carry configuration and secrets in clear text.",
         "Configure 'failover ipsec pre-shared-key' (or 'failover key').", c_failover, applies=r"^\s*failover\b",
         fix=("Encrypt failover traffic.", ["failover ipsec pre-shared-key <NEW-STRONG-KEY>"], False, "Configure the same key on both units.")),
    Rule("ASA-022", "ICMP to the firewall allowed from any address on an internet-facing interface", "Low", "Threat Protection", "ASA-TP-003",
         "{n} 'icmp permit any' line(s) apply to security-level 0 interfaces.", "Makes the firewall easier to discover and probe from the internet.",
         "Permit only the ICMP types needed (e.g. echo-reply, unreachable) from required sources.", c_icmp, applies=r"^\s*icmp\s+permit\b",
         fix=("Permit only needed ICMP types.", lambda f: [x for e in f.evidence if e.startswith("icmp permit any")
              for x in (f"icmp permit any echo-reply {e.split()[-1]}", f"icmp permit any unreachable {e.split()[-1]}", f"no {e}")], False, None)),
    Rule("ASA-023", "Stored keys not encrypted with a master passphrase", "Medium", "Cryptography", "ASA-CRYPTO-003",
         "Pre-shared and server keys are stored without AES master-passphrase encryption.",
         "Anyone with a configuration copy can recover VPN and AAA keys.", "Set a master passphrase and enable 'password encryption aes'.",
         c_master_key, fix=("Encrypt stored keys.", ["key config-key password-encryption <MASTER-PASSPHRASE>", "password encryption aes"], False,
                             "Record the master passphrase securely; it is needed to restore the configuration.")),
    # ---- rule-base analysis (app/rulebase): coverage decided on address and port ranges, not object names
    Rule("ASA-024", "Access-list entries never applied: covered by an earlier entry with the opposite action", "Medium", "Firewall Policy",
         "ASA-ACL-002", "{n} access-list entr(ies) are fully matched by an earlier entry with the opposite action, so their own action never applies.",
         "Traffic the entry was written to permit is denied, or traffic it was written to deny is permitted.",
         "Decide which action is intended. Move the later entry above the earlier one, or remove it.", c_rb_shadowed,
         applies=_EXT_ACL,
         fix=("Reorder or remove each entry that can never match.", ["show access-list <ACL>",
              "access-list <ACL> line <EARLIER-LINE> extended <ENTRY-TO-MOVE>", "no access-list <ACL> extended <ENTRY-TO-MOVE>"], True,
              "Compare hit counts first. Moving a permit above a deny opens the traffic the deny blocked.")),
    Rule("ASA-025", "Redundant access-list entries", "Low", "Firewall Policy", "ASA-ACL-003",
         "{n} access-list entr(ies) are fully matched by an earlier entry with the same action and can be removed.",
         "Redundant entries make the rule base longer and harder to review, and hide the real intent.",
         "Remove the redundant entries after checking hit counts.", c_rb_redundant, applies=_EXT_ACL,
         fix=("Remove redundant entries.", ["show access-list <ACL>", "no access-list <ACL> extended <REDUNDANT-ENTRY>"], False,
              "Confirm the hit count of the redundant entry is zero.")),
    Rule("ASA-026", "Clear-text or administrative services permitted from any source", "Medium", "Firewall Policy", "ASA-ACL-004",
         "{n} permit entr(ies) in interface access lists open clear-text or remote administration services to any source address.",
         "Credentials and data cross the network unencrypted, and administration services are exposed to every source.",
         "Limit these entries to the source networks that need them, and replace clear-text protocols with encrypted ones.",
         c_rb_exposed, applies=r"^\s*access-group\s",
         fix=("Restrict the source.", ["access-list <ACL> line <N> extended permit tcp <SOURCE> <MASK> host <SERVER> eq <PORT>",
                                       "no access-list <ACL> extended permit tcp any host <SERVER> eq <PORT>"], True,
              "Add the restricted entry before removing the open one.")),
    # ---- added in v2.5 from the firewall anomaly literature (docs/RESEARCH.md)
    Rule("ASA-032", "Access-list entries overlap with opposite actions (correlation)", "Low", "Firewall Policy", "ASA-ACL-006",
         "{n} access-list entr(ies) partly overlap an earlier entry with the opposite action, so the entry order decides the overlapping traffic.",
         "The outcome for the overlapping traffic depends on rule order rather than an explicit decision, and reordering the list changes it.",
         "For each pair, decide the intended action for the overlap and add a narrower entry above both that states it.",
         c_rb_correlated, applies=_EXT_ACL, fix=("Make the order explicit.", ["show access-list <ACL>", "access-list <ACL> line <N> extended <NARROWER-ENTRY>"], True,
              "Moving an entry changes which action applies to the overlapping traffic. Decide the intended action first.")),
    # ---- added in v2.4 after the Nipper comparison (docs/NIPPER-COMPARISON.md)
    Rule("ASA-031", "Access rule permits traffic to any destination", "Medium", "Firewall Policy", "ASA-ACL-005",
         "{n} permit entr(ies) in interface access lists allow traffic to any destination address.",
         "Hosts that should not be reachable through the firewall are reachable for the services these entries allow.",
         "Replace 'any' in the destination with the objects for the servers or networks that need the access.",
         c_rb_open_dst, applies=r"^\s*access-group\s",
         fix=("Restrict the destination.", ["access-list <ACL> line <N> extended permit tcp <SOURCE> object <SERVERS> eq <PORT>",
                                            "no access-list <ACL> extended permit tcp <SOURCE> any eq <PORT>"], True,
              "Add the restricted entry before removing the open one, or traffic in use is dropped.")),
    Rule("ASA-028", "No console idle timeout", "Low", "Management Access", "ASA-MGMT-006",
         "The console session never times out ('console timeout' absent or 0).",
         "An unattended console session stays logged in for anyone with physical access.",
         "Set a console timeout of 10 minutes or less.", c_console_timeout,
         fix=("Set a console timeout.", ["console timeout 10"], False, None)),
    Rule("ASA-029", "Proxy ARP enabled on internet-facing interfaces", "Low", "Data Plane", "ASA-DP-002",
         "{n} security-level 0 interface(s) answer ARP for addresses behind the firewall.",
         "Hosts on the untrusted segment learn which internal addresses exist, and ARP-based attacks are easier.",
         "Disable proxy ARP on untrusted interfaces unless NAT needs it.", c_proxy_arp, applies=r"^\s*security-level\s+0\b",
         fix=("Disable proxy ARP.", lambda f: [f"sysopt noproxyarp {x}" for x in names_from(f, r"nameif (\S+):")], True,
              "Some NAT designs rely on proxy ARP for mapped addresses; check NAT before disabling.")),
    Rule("ASA-030", "Scanning-threat detection not enabled", "Low", "Threat Protection", "ASA-TP-002",
         "'threat-detection scanning-threat' is not configured.", "Port and host scans against or through the firewall are neither logged nor blocked.",
         "Enable scanning-threat detection, optionally with 'shun' for hosts that scan.", c_scanning,
         fix=("Enable scanning-threat detection.", ["threat-detection scanning-threat"], False,
              "With 'shun', exclude monitoring hosts that scan legitimately.")),
    Rule("ASA-027", "Network or service objects not referenced", "Informational", "Object Hygiene", "ASA-OBJ-001",
         "{n} object(s) or object-group(s) are not referenced anywhere in the configuration.",
         "Unused objects clutter the configuration and can be attached to a rule by mistake later.",
         "Remove objects nothing references.", c_rb_unused, applies=r"^object(-group)?\s", implementation="partial",
         fix=("Remove unused objects.", lambda f: [f"no {e}" for e in f.evidence if e.startswith(("object ", "object-group "))], False,
              "Confirm the object is not used in a part of the configuration missing from the file.")),
]

PACK = Pack(vendor=CISCO_ASA, family="cisco-asa", prefix="ASA", os_name="Cisco ASA Software", rules=RULES,
            context=lambda raw: Ctx(raw), facts=_facts, document=_doc,
            collection="show running-config (and 'show version' for the exact release, model and serial)")
