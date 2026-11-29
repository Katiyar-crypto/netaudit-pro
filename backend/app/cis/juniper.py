"""CIS Juniper OS Benchmark v2.1.0 checks, over set statements (hierarchical configurations are converted first)."""
from __future__ import annotations

import re

from ..packs.base import Ctx, junos_statements
from .engine import FAIL, MANUAL, NA, PASS, absent, all_of, custom, manual, number, present, rules, when

JUNOS = "Juniper Junos"
S = "^set "
PREDEFINED = {"super-user", "superuser", "operator", "read-only", "unauthorized"}
COMMON_COMMUNITIES = {"public", "private", "community", "snmp", "snmpd", "default", "admin", "read", "write", "cisco", "juniper", "monitor", "manager", "secret", "test"}


def _each(group_rx: str, need_rx: str, need: str, absent_status: str = NA, what: str = "item"):
    """group_rx captures the identity of each item; every item needs a statement matching need_rx.format(id)."""
    def f(e):
        ids = list(dict.fromkeys(e.ctx.values(group_rx)))
        if not ids:
            return (absent_status, f"No {what} configured", [])
        bad = [i for i in ids if not e.ctx.has(need_rx.format(re.escape(i)))]
        return (FAIL, f"{len(bad)} of {len(ids)} {what}(s) without {need}: " + ", ".join(bad[:6]), []) if bad else \
            (PASS, f"All {len(ids)} {what}(s) have {need}", [])
    return f


def _users_with_classes(e):
    users = list(dict.fromkeys(e.ctx.values(r"^set system login user (\S+)")))
    return users, {u: (e.ctx.values(rf"^set system login user {re.escape(u)} class (\S+)") or [None])[0] for u in users}


def _no_class(e):
    users, cls = _users_with_classes(e)
    bad = [u for u in users if not cls[u]]
    return (NA, "No local users", []) if not users else (FAIL, "Users without a login class: " + ", ".join(bad), []) if bad else \
        (PASS, "Every user has a login class", [])


def _predefined(e):
    users, cls = _users_with_classes(e)
    bad = [u for u in users if cls[u] in PREDEFINED and u != "remote"]
    if not bad:
        return (PASS, "No user uses a predefined login class", [])
    return (MANUAL if len(bad) == 1 else FAIL, f"User(s) on predefined classes: " + ", ".join(f"{u} ({cls[u]})" for u in bad) +
            ("; acceptable only for the emergency account" if len(bad) == 1 else ""), [])


def _classes(rx: str, need: str):
    return custom(_each(r"^set system login class (\S+)", r"^set system login class {} " + rx, need, what="custom login class"))


def _common_community(e):
    names = e.ctx.values(r"^set snmp community (\S+)")
    bad = [n for n in names if n.strip('"').lower() in COMMON_COMMUNITIES]
    return (NA, "No SNMP communities", []) if not names else (FAIL, "Common community name in use", []) if bad else (PASS, "Community names are not common defaults", [])


def _ntp(e):
    servers = list(dict.fromkeys(e.ctx.values(r"^set system ntp server (\S+)")))
    return servers


def _ntp_versions(e):
    bad = e.ctx.find(r"^set system ntp server \S+ version [1-3]\b")
    return (NA, "No NTP servers", []) if not _ntp(e) else (FAIL, "NTP server(s) use a version below 4", bad) if bad else (PASS, "NTP version 4 (default) in use", [])


def _ntp_distinct_keys(e):
    servers = _ntp(e)
    if not servers:
        return (NA, "No NTP servers", [])
    keys = [(e.ctx.values(rf"^set system ntp server {re.escape(s)} key (\d+)") or [None])[0] for s in servers]
    if None in keys:
        return (FAIL, "NTP server(s) without a key", [])
    return (PASS, "Each NTP server uses its own key", []) if len(set(keys)) == len(keys) else (FAIL, "NTP servers share authentication keys", [])


def _ntp_strong(e):
    types = e.ctx.values(r"^set system ntp authentication-key \d+ type (\S+)")
    if not types:
        return (FAIL, "No NTP authentication keys", [])
    weak = [t for t in types if t.lower() not in ("sha256", "sha1", "cmac")]
    return (FAIL, "Weak NTP key type(s): " + ", ".join(weak), []) if weak else (PASS, "NTP keys use " + ", ".join(sorted(set(types))), [])


def _order_no_password(e):
    order = e.ctx.values(r"^set system authentication-order (\S+)")
    if not order:
        return (FAIL, "No authentication-order configured (local password only)", [])
    return (FAIL, "authentication-order includes 'password'; local accounts are tried on every login failure", []) if "password" in order and \
        any(x in order for x in ("tacplus", "radius")) else (PASS if any(x in order for x in ("tacplus", "radius")) else FAIL,
                                                             "authentication-order: " + " ".join(order), [])


def _syslog_hosts(n: int):
    def f(e):
        hosts = {t.split()[4] for t, _ in e.ctx.find(r"^set system syslog host \S+ any (any|info)\b") if not re.search(r"other-routing-engine|scc|sfc0", t)}
        return (PASS, f"{len(hosts)} syslog host(s) with any/info", []) if len(hosts) >= n else (FAIL, f"{len(hosts)} syslog host(s) with any/info; {n} needed", [])
    return f


def _ssh_list(kind: str, ok, need: str):
    def f(e):
        items = e.ctx.values(rf"^set system services ssh {kind} (\S+)")
        if not items:
            return (FAIL, f"SSH {kind} not restricted (defaults include weaker algorithms)", [])
        bad = [i for i in items if not ok(i.lower())]
        return (FAIL, f"Weak SSH {kind}: " + ", ".join(bad), []) if bad else (PASS, f"SSH {kind}: " + ", ".join(items), [])
    return f


def _bfd(e):
    prefixes = {re.sub(r" bfd-liveness-detection .*", "", t) for t, _ in e.ctx.find(r" bfd-liveness-detection ")}
    if not prefixes:
        return (NA, "BFD is not configured", [])
    bad = [p for p in prefixes if not e.ctx.has(re.escape(p) + r" bfd-liveness-detection authentication ")]
    return (FAIL, f"{len(bad)} BFD session(s) without authentication", []) if bad else (PASS, "All BFD sessions authenticated", [])


def _interface_descriptions(e):
    names = [n for n in dict.fromkeys(e.ctx.values(r"^set interfaces (\S+)")) if not re.match(r"(lo0|fxp\d|em\d|me\d|vme|irb|interface-range)", n)]
    if not names:
        return (NA, "No physical interfaces", [])
    bad = [n for n in names if not e.ctx.has(rf"^set interfaces {re.escape(n)} (unit \d+ )?description ")]
    return (FAIL, f"{len(bad)} interface(s) without a description: " + ", ".join(bad[:6]), []) if bad else (PASS, "All interfaces have descriptions", [])


def _lo0_single(e):
    addrs = e.ctx.find(r"^set interfaces lo0 unit \d+ family inet address ")
    return (FAIL, "No loopback address", []) if not addrs else (PASS, "One loopback address", addrs) if len(addrs) == 1 else \
        (FAIL, f"{len(addrs)} loopback addresses", addrs)


def _ospf(e):
    from ..packs.junos import c_ospf
    if not e.ctx.has(r"^set protocols ospf area "):
        return (NA, "OSPF is not configured", [])
    hits = c_ospf(e.ctx)
    return (FAIL, f"{len(hits)} OSPF interface(s) without authentication", hits[:6]) if hits else (PASS, "OSPF interfaces authenticated", [])


def _hostname_model(e):
    h = e.ctx.values(r"^set system host-name (\S+)")
    if not h:
        return (FAIL, "No host-name set", [])
    return (FAIL, f"Host-name contains a make or model: {h[0]}", []) if re.search(r"juniper|jun|acx|ex|mx|nfx|ptx|qfx|srx", h[0], re.I) else (PASS, h[0], [])


def _web(rx, need):
    return when(r"^set system services web-management ", present(r"^set system services web-management " + rx, need), "Web management (J-Web) is not enabled")


def _rest(rx, need, check=present):
    return when(r"^set system services rest ", check(r"^set system services rest " + rx, need), "REST API is not enabled")


SNMP, BGP, ISIS = r"^set snmp ", r"^set protocols bgp ", r"^set protocols isis "
CHECKS = {
    **{f"1.{i}": manual(m) for i, m in enumerate([
        "Confirm the device runs a current JTAC-recommended Junos release.", "Confirm the hardware and release are not end of life.",
        "Confirm the device is physically secured.", "Confirm configuration backups run on a schedule.",
        "Confirm backups are transferred and stored securely.", "Confirm the routing engine has maximum supported memory.",
        "Confirm log data is monitored.", "Confirm retired devices are wiped and disposed of securely."], start=1)},
    "2.1": present(r"^set interfaces lo0 unit \d+ family inet filter input(-list)? ", "lo0 inbound firewall filter"),
    **{f"2.{i}": manual("Review the routing-engine protection filter terms.") for i in range(2, 8)},
    "3.1.1": when(r"dialer-options|\bdialer\b", present(r"caller-id ", "caller-id"), "No dial-in interfaces"),
    "3.1.2": when(r"dialer-options|\bdialer\b", present(r"authentication-protocol chap|chap ", "CHAP"), "No dial-in interfaces"),
    "3.1.3": absent(r"dialer-options .*incoming-map|\bdial-in\b", "dial-in access"),
    "3.2.1": custom(_each(r"^set interfaces (\S+ unit \d+ family inet address \S+ vrrp-group \d+) ", r"^set interfaces {} authentication-key ",
                          "an authentication key", what="VRRP group")),
    "3.2.2": custom(_each(r"^set interfaces (\S+ unit \d+ family inet address \S+ vrrp-group \d+) ", r"^set interfaces {} authentication-type md5",
                          "MD5 authentication", what="VRRP group")),
    "3.3": manual("Confirm unused interfaces are disabled."),
    "3.4": custom(_interface_descriptions),
    "3.5": absent(r"^set interfaces \S+ .*\bproxy-arp\b"),
    "3.6": manual("Confirm 'no-redirects' is set under family inet on untrusted interfaces (or globally, see 6.21)."),
    "3.7": manual("Confirm 'no-redirects' is set under family inet6 on untrusted interfaces (or globally, see 6.22)."),
    "3.8": present(r"^set interfaces lo0 unit \d+ family inet address "),
    "3.9": custom(_lo0_single),
    "3.10": present(r"^set interfaces lo0 unit \d+ family inet filter input(-list)? ", "lo0 inbound firewall filter"),
    "4.1.1": when(BGP, rules("JUNOS-019"), "BGP is not configured"),
    "4.1.2": manual("IPsec SA protection of BGP is not scored by CIS; review if used."),
    "4.1.3": when(BGP, custom(lambda e: (MANUAL, "multihop is configured; confirm GTSM/TTL protection for each EBGP peer", e.ctx.find(r" multihop\b")[:3])
                              if e.ctx.has(r"^set protocols bgp .* multihop\b") else (PASS, "No multihop EBGP sessions", [])), "BGP is not configured"),
    "4.1.4": manual("Confirm bogon prefixes are filtered on EBGP sessions."),
    "4.1.5": manual("Confirm ingress prefix filtering on EBGP peers."),
    "4.1.6": when(r"^set protocols bgp group \S+ type external", present(r"^set routing-options validation ", "RPKI validation"), "No EBGP peers"),
    "4.2.1": when(ISIS, present(r"^set protocols isis .*authentication-(key|type) ", "IS-IS authentication"), "IS-IS is not configured"),
    "4.2.2": when(ISIS, present(r"^set protocols isis .*authentication-key-chain ", "IS-IS key chain (SHA-1)"), "IS-IS is not configured"),
    "4.2.3": absent(r"^set protocols isis .*no-authentication-check\b"),
    "4.2.4": absent(r"^set protocols isis .*loose-authentication-check\b"),
    "4.2.5": absent(r"^set protocols isis .*no-hello-authentication\b"),
    "4.2.6": absent(r"^set protocols isis .*no-psnp-authentication\b"),
    "4.2.7": absent(r"^set protocols isis .*no-csnp-authentication\b"),
    "4.3.1": custom(_ospf),
    "4.3.2": when(r"^set protocols ospf ", present(r"^set protocols ospf .* ipsec-sa ", "OSPF IPsec SA"), "OSPF is not configured"),
    "4.4.1": when(r"^set protocols ospf3 ", present(r"^set protocols ospf3 .* ipsec-sa ", "OSPFv3 IPsec SA"), "OSPFv3 is not configured"),
    "4.5.1": when(r"^set protocols rip ", present(r"^set protocols rip .*authentication-type md5", "RIP MD5"), "RIP is not configured"),
    "4.5.2": when(r"^set protocols rip ", present(r"^set protocols rip .*check-zero", "check-zero"), "RIP is not configured"),
    "4.6.1": custom(_bfd),
    "4.6.2": absent(r"bfd-liveness-detection authentication loose-check"),
    "4.7.1": custom(_each(r"^set protocols ldp session (\S+)", r"^set protocols ldp session {} authentication-key ", "an authentication key", what="LDP session")),
    "4.7.2": custom(_each(r"^set protocols ldp session (\S+)", r"^set protocols ldp session {} authentication-algorithm aes-128-cmac-96",
                          "AES-CMAC", what="LDP session")),
    "4.8.1": custom(_each(r"^set protocols msdp (?:group \S+ )?peer (\S+)", r"^set protocols msdp .*peer {} authentication-key ", "an authentication key", what="MSDP peer")),
    "4.9.1": when(r" family inet6 ", present(r"^set protocols neighbor-discovery secure ", "Secure Neighbor Discovery"), "IPv6 is not configured"),
    "4.10.1": absent(r"^set protocols router-discovery "),
    "4.11.1": custom(_each(r"^set protocols rsvp interface (\S+)", r"^set protocols rsvp interface {} authentication-key ", "an authentication key", what="RSVP interface")),
    "4.12.1": custom(lambda e: (MANUAL, "LLDP is enabled; confirm it is required", []) if e.ctx.has(r"^set protocols lldp ") else (PASS, "LLDP is not configured", [])),
    "4.12.2": custom(lambda e: (MANUAL, "LLDP-MED is enabled; confirm it is required", []) if e.ctx.has(r"^set protocols lldp-med ") else (PASS, "LLDP-MED is not configured", [])),
    "5.1": custom(_common_community),
    "5.2": absent(r"^set snmp community \S+ authorization read-write", "read-write community"),
    "5.3": custom(_each(r"^set snmp community (\S+)", r"^set snmp community {} (client-list-name|clients) ", "a client list", what="community")),
    "5.4": custom(_each(r"^set snmp client-list (\S+)", r"^set snmp client-list {} .*\brestrict\b", "a default restrict entry", what="client list")),
    "5.5": absent(r"^set snmp (community \S+ authorization read-write|view .* include.*write|v3 vacm .* write-view)", "SNMP write access"),
    "5.6": custom(_each(r"^set snmp v3 usm local-engine user (\S+)", r"^set snmp v3 usm local-engine user {} privacy-aes128\b", "AES-128 privacy", what="SNMPv3 user")),
    "5.7": custom(_each(r"^set snmp v3 usm local-engine user (\S+)", r"^set snmp v3 usm local-engine user {} authentication-sha", "SHA authentication", what="SNMPv3 user")),
    "5.8": when(SNMP, present(r"^set snmp interface ", "snmp interface restriction"), "SNMP is not configured"),
    "5.9": when(SNMP, manual("Confirm SNMP is only reachable on out-of-band management."), "SNMP is not configured"),
    "6.1.1": present(r"^set system accounting destination (tacplus|radius) server ", "accounting destination server"),
    "6.1.2": present(r"^set system accounting events login\b"),
    "6.1.3": present(r"^set system accounting events change-log\b"),
    "6.1.4": present(r"^set system accounting events interactive-commands\b"),
    "6.2.1": present(r"^set system archival configuration transfer-on-commit\b"),
    "6.2.2": present(r'^set system archival configuration archive-sites "?scp://', "SCP archive site"),
    "6.2.3": absent(r'^set system archival configuration archive-sites "?(ftp|http)://', "plain-text archive site"),
    "6.3.1": rules("JUNOS-014"),
    "6.3.2": custom(_order_no_password),
    "6.4.1": present(r"^set system diag-port-authentication "),
    "6.4.2": manual("Diagnostic port password complexity cannot be read from the hash."),
    "6.5.1": present(r"^set system internet-options icmpv4-rate-limit "),
    "6.5.2": present(r"^set system internet-options icmpv6-rate-limit "),
    "6.5.3": present(r"^set system internet-options no-source-quench\b"),
    "6.5.4": present(r"^set system internet-options tcp-drop-synfin-set\b"),
    "6.5.5": present(r"^set system internet-options no-tcp-reset drop-all-tcp\b"),
    "6.6.1.1": number(r"^set system login retry-options tries-before-disconnect (\d+)", lambda v: v <= 3, "3 or fewer", default_note="; the default is 10"),
    "6.6.1.2": number(r"^set system login retry-options backoff-threshold (\d+)", lambda v: v <= 2, "2 or fewer"),
    "6.6.1.3": number(r"^set system login retry-options backoff-factor (\d+)", lambda v: v >= 5, "5 or more"),
    "6.6.1.4": number(r"^set system login retry-options minimum-time (\d+)", lambda v: v >= 20, "20 seconds or more"),
    "6.6.1.5": number(r"^set system login retry-options lockout-period (\d+)", lambda v: v >= 30, "30 minutes or more"),
    "6.6.2": custom(_no_class),
    "6.6.3": _classes(r"idle-timeout \d+", "an idle timeout"),
    "6.6.4": _classes(r"permissions ", "permissions"),
    "6.6.5": _classes(r'deny-commands .*start shell', "deny-commands for 'start shell'"),
    "6.6.6": custom(_predefined),
    "6.6.7": present(r"^set system login user remote class \S+", "remote template user"),
    "6.6.8": present(r"^set system login message "),
    "6.6.9": present(r"^set system login password change-type character-sets\b"),
    "6.6.10": number(r"^set system login password minimum-changes (\d+)", lambda v: v >= 4, "4 or more"),
    "6.6.11": number(r"^set system login password minimum-length (\d+)", lambda v: v >= 10, "10 or more", default_note="; the default is 6"),
    "6.6.12": present(r"^set system login password format sha512\b"),
    "6.6.13": absent(r"^set system login user \S+ authentication ssh-(rsa|dsa|ecdsa|ed25519) ", "user SSH keys"),
    "6.6.14": manual("Confirm external AAA enforces multi-factor authentication."),
    "6.7.1": present(r"^set system ntp server "),
    "6.7.2": custom(lambda e: (PASS, f"{len(_ntp(e))} NTP servers", []) if len(_ntp(e)) >= 2 else (FAIL, f"{len(_ntp(e))} NTP server(s); 2 or more needed", [])),
    "6.7.3": present(r"^set system ntp boot-server "),
    "6.7.4": custom(_ntp_versions),
    "6.7.5": custom(_each(r"^set system ntp server (\S+)", r"^set system ntp server {} .*\bkey \d+", "a key", what="NTP server")),
    "6.7.6": custom(_ntp_distinct_keys),
    "6.7.7": custom(_ntp_strong),
    "6.8.1": present(r"^set system (tacplus|radius)-server "),
    "6.8.2": custom(_each(r"^set system (?:tacplus|radius)-server (\S+)", r"^set system (tacplus|radius)-server {} secret ", "a shared secret", absent_status=FAIL, what="AAA server")),
    "6.8.3": manual("Shared secrets are stored hashed; confirm each AAA server uses a different secret."),
    "6.8.4": when(r"^set system radius-server ", present(r"^set system radius-options password-protocol mschap-v2\b"), "RADIUS is not used"),
    "6.8.5": custom(_each(r"^set system (?:tacplus|radius)-server (\S+)", r"^set system (tacplus|radius)-server {} source-address ", "a source-address",
                          absent_status=FAIL, what="AAA server")),
    "6.9.1": custom(lambda e: (MANUAL, "Root password is set; complexity cannot be read from the hash", []) if e.ctx.has(r"^set system root-authentication encrypted-password ")
                    else (FAIL, "No root password is set", [])),
    "6.9.2": manual("Root password uniqueness cannot be read from the hash."),
    "6.9.3": absent(r"^set system root-authentication ssh-", "root SSH keys"),
    "6.10.1.1": manual("Confirm SSH is configured only where remote CLI is required."),
    "6.10.1.2": rules("JUNOS-006"),
    "6.10.1.3": number(r"^set system services ssh connection-limit (\d+)", lambda v: v <= 10, "10 or fewer"),
    "6.10.1.4": number(r"^set system services ssh rate-limit (\d+)", lambda v: v <= 4, "4 or fewer per minute"),
    "6.10.1.5": present(r"^set system services ssh root-login deny\s*$"),
    "6.10.1.6": custom(_ssh_list("ciphers", lambda c: c.startswith("aes") and ("ctr" in c or "gcm" in c), "AES CTR/GCM")),
    "6.10.1.7": custom(_ssh_list("ciphers", lambda c: c in ("aes128-gcm@openssh.com", "aes256-gcm@openssh.com"), "AES-GCM (Suite B)")),
    "6.10.1.8": custom(_ssh_list("macs", lambda c: "sha2" in c, "HMAC-SHA2")),
    "6.10.1.9": custom(_ssh_list("key-exchange", lambda c: any(x in c for x in ("sha2", "ecdh", "curve")), "SHA-2/ECDH/Curve25519")),
    "6.10.1.10": custom(_ssh_list("key-exchange", lambda c: c in ("ecdh-sha2-nistp256", "ecdh-sha2-nistp384"), "ECDH NIST P-256/P-384 (Suite B)")),
    "6.10.1.11": present(r"^set system services ssh hostkey-algorithm no-ssh-dss\b"),
    "6.10.1.12": all_of(present(r"^set system services ssh hostkey-algorithm no-ssh-dss\b"), present(r"^set system services ssh hostkey-algorithm no-ssh-rsa\b")),
    "6.10.1.13": present(r"^set system services ssh no-public-keys\b"),
    "6.10.2.1": rules("JUNOS-003"),
    "6.10.2.2": _web(r"https ", "HTTPS"),
    "6.10.2.3": _web(r"https pki-local-certificate ", "PKI certificate"),
    "6.10.2.4": when(r"^set system services web-management ", number(r"^set system services web-management session idle-timeout (\d+)", lambda v: v <= 15, "15 minutes or less"),
                     "Web management (J-Web) is not enabled"),
    "6.10.2.5": when(r"^set system services web-management ", number(r"^set system services web-management session session-limit (\d+)", lambda v: v <= 5, "5 or fewer"),
                     "Web management (J-Web) is not enabled"),
    "6.10.2.6": _web(r"https interface ", "interface restriction"),
    "6.10.2.7": when(r"^set system services web-management ", custom(lambda e: (lambda i: (PASS, "J-Web limited to management interfaces", []) if i and all(re.match(r"(fxp|em|me)\d", x) for x in i)
                     else (FAIL, "J-Web is reachable on non-management interfaces", []))(e.ctx.values(r"^set system services web-management https interface (\S+)"))),
                     "Web management (J-Web) is not enabled"),
    "6.10.3.1": rules("JUNOS-004"),
    "6.10.3.2": when(r"^set system services xnm-ssl", present(r"^set system services xnm-ssl connection-limit "), "XNM-SSL is not enabled"),
    "6.10.3.3": when(r"^set system services xnm-ssl", present(r"^set system services xnm-ssl rate-limit "), "XNM-SSL is not enabled"),
    "6.10.3.4": absent(r"^set system services xnm-ssl sslv3-support\b"),
    "6.10.4.1": when(r"^set system services netconf ", present(r"^set system services netconf ssh rate-limit "), "NETCONF is not enabled"),
    "6.10.4.2": when(r"^set system services netconf ", present(r"^set system services netconf ssh connection-limit "), "NETCONF is not enabled"),
    "6.10.5.1": _rest(r"http\b", "REST over HTTP", absent),
    "6.10.5.2": _rest(r"https\b", "REST over HTTPS"),
    "6.10.5.3": _rest(r"https server-certificate ", "server certificate"),
    "6.10.5.4": _rest(r"https mutual-authentication ", "mutual authentication"),
    "6.10.5.5": when(r"^set system services rest ", custom(lambda e: (lambda s: (FAIL, "REST cipher suites not set", []) if not s else
                     (FAIL, "Weak REST cipher suites", []) if any(re.search(r"rc4|3des|md5|sha(?!256|384)", x) for x in s) else (PASS, "REST cipher suites set", []))(
                     e.ctx.values(r"^set system services rest https cipher-suites (\S+)"))), "REST API is not enabled"),
    "6.10.5.6": _rest(r"https cipher-suites (tls12-ecdhe-ecdsa-with-aes-256-gcm-sha384|tls12-ecdhe-ecdsa-with-aes-128-gcm-sha256)", "Suite B cipher suites"),
    "6.10.5.7": _rest(r"enable-explorer\b", "REST API explorer", absent),
    "6.10.5.8": _rest(r"control allowed-sources ", "allowed sources"),
    "6.10.5.9": _rest(r"control connection-limit ", "connection limit"),
    "6.10.5.10": _rest(r"https addresses ", "service addresses"),
    "6.10.5.11": when(r"^set system services rest ", manual("Confirm REST service addresses are on out-of-band management only."), "REST API is not enabled"),
    "6.10.6": rules("JUNOS-001"),
    "6.10.7": absent(r"^set system services reverse telnet\b"),
    "6.10.8": rules("JUNOS-002"),
    "6.10.9": absent(r"^set system services finger\b"),
    "6.10.10": custom(lambda e: (MANUAL, "DHCP service configured; confirm it is used", e.ctx.find(r"^set system services (dhcp|dhcp-local-server) ")[:2])
                      if e.ctx.has(r"^set system services (dhcp|dhcp-local-server)\b") else (PASS, "No DHCP service", [])),
    "6.11.1": present(r"^set system ports auxiliary disable\b"),
    "6.11.2": custom(lambda e: (NA, "Auxiliary port disabled", []) if e.ctx.has(r"^set system ports auxiliary disable\b") else
                     present(r"^set system ports auxiliary insecure\b")(e)),
    "6.11.3": present(r"^set system ports console disable\b"),
    "6.11.4": present(r"^set system ports console insecure\b"),
    "6.11.5": present(r"^set system ports console log-out-on-disconnect\b"),
    "6.12.1": custom(_syslog_hosts(1)),
    "6.12.2": custom(_syslog_hosts(2)),
    "6.12.3": present(r"^set system syslog file \S+ firewall any\b"),
    "6.12.4": present(r"^set system syslog file \S+ authorization any\b"),
    "6.12.5": present(r"^set system syslog file \S+ interactive-commands any\b"),
    "6.12.6": all_of(present(r"^set system syslog file messages authorization info\b"), present(r"^set system syslog file messages any \S+")),
    "6.13": absent(r"^set system autoinstallation\b"),
    "6.14": present(r"^set system encrypt-configuration-files\b"),
    "6.15": present(r"^set system no-multicast-echo\b"),
    "6.16": present(r"^set system no-ping-record-route\b"),
    "6.17": present(r"^set system no-ping-time-stamp\b"),
    "6.18": present(r"^set system time-zone (UTC|GMT|Etc/UTC|Etc/GMT)\b", "time-zone UTC"),
    "6.19": custom(_hostname_model),
    "6.20": present(r"^set system default-address-selection\b"),
    "6.21": rules("JUNOS-021"),
    "6.22": when(r" family inet6\b", present(r"^set system no-redirects-ipv6\b"), "IPv6 is not configured"),
    "6.23": present(r"^set system pic-console-authentication "),
}

BENCHMARKS = [("junos", JUNOS, CHECKS, lambda f: True, lambda parsed: Ctx(parsed.raw, junos_statements(parsed.raw)))]
