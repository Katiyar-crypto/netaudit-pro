"""Arista EOS checks, from 'show running-config'.

Requirements follow Arista's hardening guidance and the DISA Arista MLS NDM STIG (NetAudit's wording).
"""
from __future__ import annotations

import re

from .base import Ctx, Pack, Rule, child

EOS = "Arista EOS"


def _missing(text):
    return [(text, None)]


def _block(ctx, header):
    b = ctx.blocks(header)
    return b[0] if b else (None, [])


def c_telnet(ctx):
    head, kids = _block(ctx, r"^management telnet\s*$")
    return [head] if head and child(kids, r"^no shutdown\s*$") else []


def c_eapi_http(ctx):
    head, kids = _block(ctx, r"^management api http-commands\s*$")
    if not head or not child(kids, r"^no shutdown\s*$"):
        return []
    return [h for h in [child(kids, r"^protocol http(\s|$)")] if h]


def c_community(ctx):
    return ctx.find(r"^snmp-server community\s+")


def c_logging(ctx):
    return [] if ctx.has(r"^logging (vrf \S+ )?host\s+") else _missing("No 'logging host' is configured")


def c_ntp(ctx):
    return [] if ctx.has(r"^ntp server\s+") else _missing("No 'ntp server' is configured")


def c_ntp_auth(ctx):
    out = [] if ctx.has(r"^ntp authenticate(\s+servers)?\s*$") else [("ntp authenticate is not configured", None)]
    if not ctx.has(r"^ntp trusted-key\s+"):
        out.append(("No 'ntp trusted-key' is configured", None))
    return out + [(t, n) for t, n in ctx.find(r"^ntp server\s+") if not re.search(r"\bkey\s+\d+", t)]


def c_banner(ctx):
    return [] if ctx.has(r"^banner (login|motd)\s*$") else _missing("No login or MOTD banner is configured")


def c_idle(ctx):
    out = []
    for header in ("management ssh", "management console"):
        head, kids = _block(ctx, rf"^{header}\s*$")
        t = child(kids, r"^idle-timeout\s+(\d+)") if head else None
        if not t:
            out.append((f"{header}: no idle-timeout (default never)", head[1] if head else None))
        elif int(t[0].split()[1]) == 0 or int(t[0].split()[1]) > 10:
            out.append((f"{header}: {t[0]}", t[1]))
    return out


def c_ssh_acl(ctx):
    head, kids = _block(ctx, r"^management ssh\s*$")
    if child(kids, r"^ip access-group\s+\S+(\s+vrf\s+\S+)?\s+in\b"):
        return []
    for (h, _), k in ctx.blocks(r"^system control-plane\s*$"):
        if child(k, r"^ip access-group\s+\S+(\s+vrf\s+\S+)?\s+in\b"):
            return []
    return [head] if head else _missing("SSH is not restricted by an ACL (management ssh / ip access-group, or system control-plane ACL)")


def c_aaa(ctx):
    return [] if ctx.has(r"^aaa authentication login default group\s+\S+") else \
        _missing("No 'aaa authentication login default group <TACACS+/RADIUS group>' is configured")


def c_nopassword(ctx):
    return ctx.find(r"^username\s+\S+\s+.*\bnopassword\b") + ctx.find(r"^username\s+\S+\s+.*\bsecret\s+0\s+")


def c_root(ctx):
    return ctx.find(r"^aaa root secret\s+")


def c_acl_any(ctx):
    applied = set(ctx.values(r"^\s*ip access-group\s+(\S+)\s+(?:in|out)\b"))
    out = []
    for (h, n), kids in ctx.blocks(r"^ip access-list\s+(standard\s+)?\S+"):
        name = h.split()[-1]
        if name in applied:
            out += [(f"{h}: {t}", ln) for t, ln in kids if re.match(r"^(\d+\s+)?permit\s+ip\s+any\s+any\s*(log)?$", t, re.I)]
    return out


def c_bgp(ctx):
    out = []
    for (h, n), kids in ctx.blocks(r"^router bgp\s+\d+"):
        texts = [k for k, _ in kids]
        for t, ln in kids:
            m = re.match(r"^neighbor\s+(\S+)\s+remote-as\s+\S+", t)
            if not m:
                continue
            nb = m.group(1)
            group = next((x.split()[3] for x in texts if re.match(rf"^neighbor\s+{re.escape(nb)}\s+peer group\s+\S+", x)), None)
            if not any(re.match(rf"^neighbor\s+({re.escape(nb)}{'|' + re.escape(group) if group else ''})\s+password\s+", x) for x in texts):
                out.append((t, ln))
    return out


def c_ciphers(ctx):
    head, kids = _block(ctx, r"^management ssh\s*$")
    return [(t, n) for t, n in kids if re.match(r"^(cipher|mac|key-exchange)\s+.*\b(3des-cbc|aes\d+-cbc|hmac-md5|hmac-sha1(?!-)|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1)\b", t, re.I)]


def _doc(ctx: Ctx) -> dict:
    interfaces = []
    for (h, n), kids in ctx.blocks(r"^interface\s+\S+"):
        get = lambda p: (child(kids, p) or ("", None))[0]
        interfaces.append({"name": h.split(None, 1)[1], "description": get(r"^description\s").partition(" ")[2],
                           "address": get(r"^ip address\s").partition("address ")[2], "vrf": get(r"^vrf\s").partition(" ")[2],
                           "status": "shutdown" if child(kids, r"^shutdown\s*$") else "",
                           "switchport": get(r"^switchport mode\s").partition("mode ")[2] or ("routed" if child(kids, r"^no switchport\s*$") else ""),
                           "acl_in": " ".join(re.findall(r"ip access-group (\S+) in", " ".join(k for k, _ in kids))),
                           "acl_out": " ".join(re.findall(r"ip access-group (\S+) out", " ".join(k for k, _ in kids)))})
    users = [{"name": t.split()[1], "privilege": " ".join(re.findall(r"\b(?:privilege\s+\d+|role\s+\S+)", t)),
              "credential": "none" if "nopassword" in t else "cleartext" if re.search(r"secret 0\b", t) else "hashed" if "secret" in t else "SSH key only"}
             for t, _ in ctx.find(r"^username\s+\S+")]
    services = [{"service": h.split(None, 1)[1], "setting": "enabled" if child(k, r"^no shutdown\s*$") else "default"} for (h, _), k in ctx.blocks(r"^management\s+\S+")]
    return {"interfaces": interfaces, "users": users, "services": services}


def _facts(text: str) -> dict:
    out = {}
    m = re.search(r"(?im)^!\s*device:\s*\S+\s*\(([^,]+),\s*EOS-([\w.]+)", text)
    if m:
        out["model"], out["os_version"] = m.group(1).strip(), m.group(2)
    m = re.search(r"(?im)^\s*Software image version:\s*(\S+)", text)
    if m:
        out["os_version"] = m.group(1)
    for key, pattern in (("model", r"(?im)^\s*Arista\s+(DCS-\S+|CCS-\S+)"), ("serial_number", r"(?im)^\s*Serial number:\s*(\S+)")):
        m = re.search(pattern, text)
        if m and not out.get(key):
            out[key] = m.group(1)
    return out


RULES = [
    Rule("EOS-001", "Telnet management enabled", "High", "Management Access", "EOS-MGMT-001", "The Telnet server is enabled.",
         "Telnet sends credentials and sessions in clear text.", "Shut down 'management telnet' and use SSH.", c_telnet,
         fix=("Disable Telnet.", ["management telnet", "   shutdown"], True, "Confirm SSH access first.")),
    Rule("EOS-002", "eAPI reachable over HTTP", "High", "Management Access", "EOS-MGMT-002", "The eAPI (http-commands) accepts clear-text HTTP.",
         "API credentials and commands can be intercepted.", "Disable 'protocol http' and use HTTPS only.", c_eapi_http,
         fix=("Disable eAPI over HTTP.", ["management api http-commands", "   no protocol http", "   protocol https"], False, None)),
    Rule("EOS-003", "SSH not restricted by an ACL", "High", "Management Access", "EOS-MGMT-003",
         "SSH management is not limited to the management network by an ACL.", "Anyone who can reach the switch can attempt to log in.",
         "Apply an inbound ACL under 'management ssh' (or the control-plane ACL) that permits only management hosts.", c_ssh_acl,
         fix=("Restrict SSH.", ["ip access-list MGMT-ONLY", "   10 permit tcp <MGMT-SUBNET>/<LEN> any eq ssh", "management ssh",
                                "   ip access-group MGMT-ONLY in"], True, "Include your own address in MGMT-ONLY.")),
    Rule("EOS-004", "SNMP community strings configured", "Medium", "SNMP", "EOS-SNMP-001", "{n} SNMPv1/v2c community string(s) are configured.",
         "Community strings travel in clear text.", "Use SNMPv3 with SHA authentication and AES privacy.", c_community,
         fix=("Replace communities with SNMPv3.", ["no snmp-server community <COMMUNITY>", "snmp-server group <GROUP> v3 priv",
                                                   "snmp-server user <USER> <GROUP> v3 auth sha256 <AUTH-PASS> priv aes <PRIV-PASS>"], False, None)),
    Rule("EOS-005", "No remote syslog server", "Medium", "Logging", "EOS-LOG-001", "No syslog host is configured.",
         "Logs stay on the switch and are lost on reboot or tampering.", "Send logs to at least one central syslog server.", c_logging,
         fix=("Send logs to syslog.", ["logging host <SYSLOG-IP>", "logging trap informational"], False, None)),
    Rule("EOS-006", "No NTP server configured", "Low", "Time", "EOS-TIME-001", "No NTP server is configured.",
         "Inaccurate clocks make log correlation unreliable.", "Configure at least two NTP servers.", c_ntp,
         fix=("Configure NTP.", ["ntp server <NTP-IP-1>", "ntp server <NTP-IP-2>"], False, None)),
    Rule("EOS-007", "NTP sources not authenticated", "Low", "Time", "EOS-TIME-002", "NTP authentication is incomplete ({n} item(s)).",
         "A spoofed time source can shift the clock.", "Enable NTP authentication with a trusted key used by every server.", c_ntp_auth,
         applies=r"^\s*ntp\s+server\b", fix=("Authenticate NTP.", ["ntp authentication-key 1 sha1 <NTP-KEY>", "ntp trusted-key 1",
                                                                     "ntp authenticate", "ntp server <NTP-IP> key 1"], False, None)),
    Rule("EOS-008", "No login banner", "Low", "Administration", "EOS-ADM-001", "No login or MOTD banner is configured.",
         "Users are not warned that access is restricted and monitored.", "Configure a banner with the approved notice.", c_banner,
         fix=("Add a banner.", ["banner login", "<APPROVED-NOTICE-TEXT>", "EOF"], False, None)),
    Rule("EOS-009", "Management idle timeout missing or too long", "Medium", "Administration", "EOS-ADM-002",
         "{n} management session type(s) have no idle timeout or one above 10 minutes.", "Unattended sessions can be used by someone else.",
         "Set 'idle-timeout 10' or less under management ssh and management console.", c_idle,
         fix=("Set idle timeouts.", ["management ssh", "   idle-timeout 10", "management console", "   idle-timeout 10"], False, None)),
    Rule("EOS-010", "Administrator logins not using a central AAA server", "Medium", "Authentication", "EOS-AUTH-001",
         "Logins are not authenticated against a TACACS+ or RADIUS group.", "Accounts are managed per device, without central control or accounting.",
         "Configure 'aaa authentication login default group <group> local'.", c_aaa,
         fix=("Use central AAA.", ["tacacs-server host <SERVER-IP> key 7 <KEY>", "aaa group server tacacs+ <GROUP>", "   server <SERVER-IP>",
                                   "aaa authentication login default group <GROUP> local"], True, "Test in a second session first.")),
    Rule("EOS-011", "Local account without a password or with a clear-text secret", "High", "Authentication", "EOS-AUTH-002",
         "{n} local account(s) have no password or a type 0 secret.", "The account can be used without knowing a password, or the password is readable.",
         "Set a hashed secret (or SSH key only, with 'nopassword' removed after review).", c_nopassword,
         fix=("Set hashed secrets.", lambda f: [f"username {e.split()[1]} secret <NEW-STRONG-SECRET>" for e in f.evidence if e.startswith("username")], False, None)),
    Rule("EOS-012", "Linux root account enabled", "Medium", "Authentication", "EOS-AUTH-003", "A secret is set for the Linux 'root' account.",
         "root bypasses EOS authorization and accounting.", "Remove 'aaa root secret' unless required, then disable root with 'no aaa root'.",
         c_root, fix=("Disable the root account.", ["no aaa root"], False, None)),
    Rule("EOS-013", "Applied ACL permits any IP traffic", "High", "Access Control", "EOS-ACL-001", "{n} entr(ies) in applied ACLs permit ip any any.",
         "The ACL does not restrict traffic where it is applied.", "Replace permit ip any any with the required sources, destinations and services.",
         c_acl_any, applies=r"^\s*ip\s+access-list\b",
         fix=("Replace the permit-any entry.", lambda f: [x for e in f.evidence for name, entry in [e.split(": ", 1)] for x in
              (name, "   5 permit tcp <SOURCE>/<LEN> <DESTINATION>/<LEN> eq <PORT>", f"   no {entry}")], True,
              "Agree the required flows first; removing the entry stops all other traffic.")),
    Rule("EOS-014", "BGP neighbor without authentication", "Medium", "Routing", "EOS-RT-001", "{n} BGP neighbor(s) have no password.",
         "Sessions can be reset or routes injected by spoofed peers.", "Configure 'neighbor <peer> password' for every neighbor or peer group.",
         c_bgp, applies=r"^\s*router\s+bgp\b",
         fix=("Authenticate BGP.", lambda f: ["router bgp <ASN>"] + [f"   neighbor {e.split()[1]} password <BGP-KEY>" for e in f.evidence if e.startswith("neighbor")], True,
              "Configure the same key on the peer; sessions reset.")),
    Rule("EOS-015", "Weak SSH algorithms allowed", "Medium", "Cryptography", "EOS-CRYPTO-001", "{n} SSH algorithm setting(s) include CBC ciphers, MD5/SHA-1 MACs or SHA-1 key exchange.",
         "Weak algorithms can allow session decryption or tampering.", "Allow only AES-CTR/GCM, HMAC-SHA2 and modern key exchange.", c_ciphers,
         applies=r"^\s*management\s+ssh\b",
         fix=("Restrict SSH algorithms.", ["management ssh", "   cipher aes256-ctr aes256-gcm@openssh.com", "   mac hmac-sha2-256 hmac-sha2-512",
                                           "   key-exchange ecdh-sha2-nistp256 diffie-hellman-group16-sha512"], False, None)),
]

PACK = Pack(vendor=EOS, family="arista-eos", prefix="EOS", os_name="EOS", rules=RULES, context=lambda raw: Ctx(raw), facts=_facts,
            document=_doc, collection="show running-config (and 'show version' for the exact release, model and serial)")
