"""Built-in DISA STIG checks for Cisco IOS / IOS XE (NDM and RTR STIGs), evaluated from the configuration.

Each check follows the "Check Text" of the DISA rule with the same STIG ID (CISC-ND-*, CISC-RT-*). The STIG IDs are
shared by the Cisco IOS XE Router, IOS XE Switch, IOS Router and IOS Switch NDM STIGs, so one implementation serves
all of them. A check returns one of:

    PASS            -> Not a Finding          FAIL -> Open
    NOT_APPLICABLE  -> Not Applicable         MANUAL_REVIEW -> Not Reviewed (with what to verify)

Checks never decide what only a person can (for example whether an ACL permits only the management network, which
interfaces are external, or whether a release is still supported); those return MANUAL_REVIEW with the evidence found.
Results are computed when the audit runs and stored per device; an analyst's manual review or explicit check
bindings take precedence over them.
"""
from __future__ import annotations

import re
from typing import Callable

CHECKS_VERSION = 1
Result = tuple[str, str]


# --------------------------------------------------------------------------- parsing helpers
class Cfg:
    def __init__(self, raw: str):
        self.raw = raw.replace("\r\n", "\n").replace("\r", "\n")
        self.lines = self.raw.split("\n")

    def has(self, pattern: str) -> bool:
        return re.search(pattern, self.raw, re.I | re.M) is not None

    def all(self, pattern: str) -> list[re.Match]:
        return list(re.finditer(pattern, self.raw, re.I | re.M))

    def blocks(self, header: str) -> list[tuple[str, list[str]]]:
        """Top-level sections whose first line matches `header`; children are the indented lines that follow."""
        out, cur = [], None
        rx = re.compile(header, re.I)
        for line in self.lines:
            if line and not line[0].isspace():
                cur = None
                if rx.match(line.strip()):
                    cur = (line.strip(), [])
                    out.append(cur)
            elif cur is not None and line.strip() and line.strip() != "!":
                cur[1].append(line.strip())
        return out

    def interfaces(self) -> list[tuple[str, list[str]]]:
        return [(h.split(None, 1)[1] if " " in h else h, body) for h, body in self.blocks(r"^interface\s+\S+")]


def _active_vty(cfg: Cfg) -> list[tuple[str, list[str], int]]:
    """VTY line blocks that accept connections, with the number of lines in each block."""
    out = []
    for h, body in cfg.blocks(r"^line\s+vty\s+\d+"):
        nums = [int(x) for x in re.findall(r"\d+", h)[:2]]
        count = (nums[1] - nums[0] + 1) if len(nums) == 2 else 1
        transport = next((b for b in body if b.startswith("transport input")), "")
        if transport.strip() == "transport input none" or "no exec" in body:
            continue
        out.append((h, body, count))
    return out


def _http_enabled(cfg: Cfg) -> bool:
    return cfg.has(r"^ip http (secure-)?server\s*$")


def _acl_lines(cfg: Cfg, name: str) -> list[str]:
    named = [body for h, body in cfg.blocks(rf"^ip access-list\s+(standard|extended)\s+{re.escape(name)}$")]
    if named:
        return named[0]
    return [m.group(1).strip() for m in cfg.all(rf"^access-list\s+{re.escape(name)}\s+(.*)$")]


def _acl_entry_size(line: str) -> int:
    """Number of source addresses an ACL permit/deny entry covers (standard or extended)."""
    t = re.sub(r"^\d+\s+", "", line).split()
    if len(t) < 2:
        return 0
    rest = t[1:] if t[0] in ("permit", "deny") else t
    if rest and rest[0] in ("ip", "tcp", "udp", "icmp", "gre", "esp", "ahp", "ospf", "eigrp", "pim", "igmp") or (rest and rest[0].isdigit() and "." not in rest[0]):
        rest = rest[1:]
    if not rest:
        return 0
    if rest[0] == "any":
        return 2 ** 32
    if rest[0] == "host":
        return 1
    if len(rest) > 1 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", rest[1]):
        return 2 ** sum(bin(int(o)).count("1") for o in rest[1].split("."))
    return 1


def _bgp(cfg: Cfg) -> tuple[str | None, dict[str, list[str]]]:
    """(local AS, {neighbor or peer-group: [its statements]}) across the BGP process and its address families."""
    blocks = cfg.blocks(r"^router bgp\s+\d+")
    if not blocks:
        return None, {}
    asn = blocks[0][0].split()[2]
    peers: dict[str, list[str]] = {}
    for line in blocks[0][1]:
        m = re.match(r"neighbor\s+(\S+)\s+(.*)$", line)
        if m:
            peers.setdefault(m.group(1), []).append(m.group(2))
    return asn, peers


def _effective(peers: dict[str, list[str]], peer: str) -> list[str]:
    """A neighbor's statements plus those inherited from its peer-group."""
    own = peers.get(peer, [])
    group = next((s.split()[1] for s in own if re.match(r"peer-group\s+\S+$", s)), None)
    return own + (peers.get(group, []) if group else [])


def _real_neighbors(peers: dict[str, list[str]]) -> list[str]:
    return [p for p in peers if any(s.startswith("remote-as") for s in _effective(peers, p)) and
            not any(s == "peer-group" for s in peers[p])]


# --------------------------------------------------------------------------- NDM checks
def _archive_logging(cfg: Cfg) -> bool:
    for _, body in cfg.blocks(r"^archive$"):
        if any(b == "log config" for b in body) and any(b == "logging enable" for b in body):
            return True
    return False


def nd_archive(cfg: Cfg) -> Result:
    if _archive_logging(cfg):
        return "PASS", "Configuration change logging is enabled (archive / log config / logging enable)."
    return "FAIL", "archive / log config / logging enable is not configured, so configuration changes are not logged."


def nd_000010(cfg: Cfg) -> Result:
    problems = []
    vty = _active_vty(cfg)
    total = sum(c for _, _, c in vty)
    limited = any(any(b.startswith("session-limit") for b in body) for _, body, _ in vty)
    if vty and not limited and total > 2:
        problems.append(f"{total} VTY lines accept connections and no session-limit is set")
    if _http_enabled(cfg) and not cfg.has(r"^ip http max-connections\s+\d+"):
        problems.append("the HTTP(S) server is enabled without ip http max-connections")
    if problems:
        return "FAIL", "; ".join(problems).capitalize() + "."
    return "PASS", f"Management sessions are limited ({'session-limit' if limited else f'{total} active VTY line(s)'})."


def nd_000140(cfg: Cfg) -> Result:
    vty = _active_vty(cfg)
    if not vty:
        return "PASS", "No VTY line accepts connections."
    missing = [h for h, body, _ in vty if not any(re.match(r"access-class\s+\S+\s+in\b", b) for b in body)]
    if missing:
        return "FAIL", "No inbound access-class on: " + ", ".join(missing) + "."
    acls = {re.match(r"access-class\s+(\S+)\s+in", b).group(1) for _, body, _ in vty for b in body if re.match(r"access-class\s+\S+\s+in\b", b)}
    open_any = [a for a in acls if any(re.match(r"(\d+\s+)?permit\s+(ip\s+)?any\b", x) for x in _acl_lines(cfg, a))]
    undefined = [a for a in acls if not _acl_lines(cfg, a)]
    if undefined:
        return "FAIL", "VTY access-class refers to undefined ACL(s): " + ", ".join(sorted(undefined)) + "."
    if open_any:
        return "FAIL", "VTY ACL permits any source: " + ", ".join(sorted(open_any)) + "."
    widest = max((_acl_entry_size(x) for a in acls for x in _acl_lines(cfg, a) if re.match(r"(\d+\s+)?permit\b", x)), default=0)
    if widest > 256:
        return "FAIL", (f"VTY ACL permits ranges larger than a /24 (up to {widest:,} addresses); "
                        "only the management network's hosts should be allowed.")
    return "MANUAL_REVIEW", ("Every VTY line has an inbound ACL (" + ", ".join(sorted(acls)) +
                             "). Verify that it permits only the management network.")


def nd_000150(cfg: Cfg) -> Result:
    m = cfg.all(r"^login block-for\s+\d+\s+attempts\s+(\d+)\s+within\s+\d+")
    if not m:
        return "FAIL", "login block-for ... attempts 3 ... is not configured."
    attempts = int(m[0].group(1))
    if attempts > 3:
        return "FAIL", f"login block-for allows {attempts} attempts; the STIG requires 3 or fewer."
    return "PASS", f"Logins are blocked after {attempts} failed attempts."


def nd_000160(cfg: Cfg) -> Result:
    if not cfg.has(r"^banner\s+(login|motd)\b"):
        return "FAIL", "No login or MOTD banner is configured."
    return "MANUAL_REVIEW", "A login/MOTD banner is configured. Verify its wording against the required notice and consent text."


def nd_000210(cfg: Cfg) -> Result:
    missing = [x for x, ok in (("logging userinfo", cfg.has(r"^logging userinfo\s*$")),
                               ("archive / log config / logging enable", _archive_logging(cfg))) if not ok]
    if missing:
        return "FAIL", "Not configured: " + ", ".join(missing) + "."
    return "PASS", "Administrator activity is logged (logging userinfo and configuration change logging)."


def nd_000280(cfg: Cfg) -> Result:
    if cfg.has(r"^service timestamps log datetime\b"):
        return "PASS", "Log records carry date and time (service timestamps log datetime)."
    return "FAIL", "service timestamps log datetime is not configured."


def nd_000290(cfg: Cfg) -> Result:
    bound = {m.group(1) for m in cfg.all(r"^\s+ip access-group\s+(\S+)\s+(in|out)\b")}
    if not bound:
        return "FAIL", "No ACL is applied to an interface, so dropped packets are not logged."
    unlogged = []
    for name in sorted(bound):
        for line in _acl_lines(cfg, name):
            if re.match(r"(\d+\s+)?deny\b", line) and "log-input" not in line:
                unlogged.append(f"{name}: {line}")
    if unlogged:
        return "FAIL", f"{len(unlogged)} deny statement(s) in interface ACLs lack log-input, e.g. {unlogged[0]}."
    return "PASS", "Every deny statement in interface ACLs logs with log-input."


def _file_privilege(cfg: Cfg) -> Result:
    m = cfg.all(r"^file privilege\s+(\d+)")
    if m and m[0].group(1) != "15":
        return "FAIL", f"file privilege {m[0].group(1)} lets non-level-15 users access the file system."
    return "PASS", "File system access requires privilege level 15 (default)."


def nd_000380(cfg: Cfg) -> Result:
    if not cfg.has(r"^logging persistent\b"):
        return "NOT_APPLICABLE", "Persistent logging is not enabled."
    return _file_privilege(cfg)


def nd_000460(cfg: Cfg) -> Result:
    return _file_privilege(cfg)


ND_000470_SERVICES = [r"boot network", r"ip boot server", r"ip bootp server", r"ip dns server", r"ip identd", r"ip finger",
                      r"ip http server", r"ip rcmd rcp-enable", r"ip rcmd rsh-enable", r"service config", r"service finger",
                      r"service tcp-small-servers", r"service udp-small-servers", r"service pad"]


def nd_000470(cfg: Cfg) -> Result:
    found = [s for s in ND_000470_SERVICES if cfg.has(rf"^{s}\b(?!-)\s*(\S.*)?$") and not cfg.has(rf"^no {s}\b")]
    found = [s for s in found if not (s == "ip http server" and not cfg.has(r"^ip http server\s*$"))]
    if found:
        return "FAIL", "Unnecessary or nonsecure services enabled: " + ", ".join(found) + "."
    if cfg.has(r"^service call-home\s*$"):
        return "MANUAL_REVIEW", "service call-home is enabled; it is allowed only where needed for Smart Licensing on legacy devices."
    return "PASS", "None of the listed unnecessary services are enabled."


def nd_000490(cfg: Cfg) -> Result:
    users = [m.group(1) for m in cfg.all(r"^username\s+(\S+)")]
    users = sorted(set(users))
    if not users:
        return "FAIL", "No local account of last resort is configured."
    if len(users) > 1:
        return "FAIL", f"{len(users)} local accounts are configured; only one account of last resort is allowed."
    logins = [m.group(0) for m in cfg.all(r"^aaa authentication login\s+\S+\s+.*$")]
    if not logins:
        return "FAIL", "One local account exists, but no AAA login method list uses an authentication server first."
    bad = [x for x in logins if re.search(r"\blocal\b", x) and not re.search(r"\bgroup\s+\S+.*\blocal\b", x)]
    if bad:
        return "FAIL", "Local authentication is not configured as the fallback after the server group: " + bad[0] + "."
    return "PASS", "One local account; AAA uses the server group first and local only as fallback."


CC_FIELDS = {"CISC-ND-000550": ("min-length", 15, "a minimum length of 15"), "CISC-ND-000570": ("upper-case", 1, "an uppercase character"),
             "CISC-ND-000580": ("lower-case", 1, "a lowercase character"), "CISC-ND-000590": ("numeric-count", 1, "a numeric character"),
             "CISC-ND-000600": ("special-case", 1, "a special character"), "CISC-ND-000610": ("char-changes", 8, "8 changed characters")}


def _common_criteria(stig_id: str) -> Callable[[Cfg], Result]:
    field, minimum, label = CC_FIELDS[stig_id]

    def check(cfg: Cfg) -> Result:
        policies = cfg.blocks(r"^aaa common-criteria policy\s+\S+")
        if not policies:
            return "FAIL", f"No aaa common-criteria password policy is configured (requires {label})."
        for h, body in policies:
            v = next((int(m.group(1)) for b in body for m in [re.match(rf"{field}\s+(\d+)", b)] if m), None)
            if v is not None and v >= minimum:
                return "PASS", f"{h.split()[-1]}: {field} {v}."
        return "FAIL", f"No common-criteria policy sets {field} {minimum} or more (requires {label})."
    return check


def nd_000620(cfg: Cfg) -> Result:
    if cfg.has(r"^service password-encryption\s*$"):
        return "PASS", "service password-encryption is enabled."
    return "FAIL", "service password-encryption is not enabled."


def _timeout_minutes(body: list[str]) -> float | None:
    m = next((re.match(r"exec-timeout\s+(\d+)(?:\s+(\d+))?", b) for b in body if b.startswith("exec-timeout")), None)
    if not m:
        return None
    return int(m.group(1)) + int(m.group(2) or 0) / 60


def nd_000720(cfg: Cfg) -> Result:
    problems = []
    for h, body in cfg.blocks(r"^line\s+con\s+\d+") + [(h, b) for h, b, _ in _active_vty(cfg)]:
        t = _timeout_minutes(body)
        if t is None:
            problems.append(f"{h}: default 10 minutes")
        elif t == 0 or t > 5:
            problems.append(f"{h}: {'disabled' if t == 0 else f'{t:g} minutes'}")
    if _http_enabled(cfg):
        m = cfg.all(r"^ip http timeout-policy idle\s+(\d+)")
        if not m or int(m[0].group(1)) > 300:
            problems.append("HTTP(S) server idle timeout not set to 300 seconds or less")
    if problems:
        return "FAIL", "Idle timeout above five minutes: " + "; ".join(problems) + "."
    return "PASS", "All management sessions time out after five minutes or less."


def nd_000980(cfg: Cfg) -> Result:
    if cfg.has(r"^logging buffered\s+\d+"):
        return "PASS", "A logging buffer size is configured."
    return "FAIL", "logging buffered <size> is not configured."


def nd_001000(cfg: Cfg) -> Result:
    m = cfg.all(r"^logging trap\s+(\S+)")
    if m and m[0].group(1).lower() in ("emergencies", "alerts", "0", "1"):
        return "FAIL", f"logging trap {m[0].group(1)} suppresses critical audit-failure alerts."
    return "PASS", f"Syslog trap level is {m[0].group(1) if m else 'informational (default)'}, which includes critical events."


def nd_001030(cfg: Cfg) -> Result:
    servers = {m.group(2) for m in cfg.all(r"^ntp server\s+(vrf\s+\S+\s+)?(\S+)")}
    if len(servers) >= 2:
        return "PASS", f"{len(servers)} NTP servers are configured."
    return "FAIL", f"{len(servers) or 'No'} NTP server{'s are' if len(servers) != 1 else ' is'} configured; at least two are required."


def _snmp(cfg: Cfg) -> tuple[list[str], list[re.Match], list[re.Match]]:
    communities = [m.group(1) for m in cfg.all(r"^snmp-server community\s+(\S+)")]
    groups = cfg.all(r"^snmp-server group\s+(\S+)\s+v3\s+(auth|noauth|priv)\b")
    users = cfg.all(r"^snmp-server user\s+(\S+)\s+\S+\s+v3\b(.*)$")
    return communities, groups, users


def nd_001130(cfg: Cfg) -> Result:
    communities, groups, users = _snmp(cfg)
    if not communities and not groups and not cfg.has(r"^snmp-server\b"):
        return "NOT_APPLICABLE", "SNMP is not configured."
    if communities:
        return "FAIL", f"{len(communities)} SNMPv1/v2c community string(s) are configured; they are not authenticated with an HMAC."
    if any(g.group(2).lower() == "noauth" for g in groups):
        return "FAIL", "An SNMPv3 group uses noauth."
    if any(re.search(r"\bauth\s+md5\b", u.group(2), re.I) for u in users):
        return "FAIL", "An SNMPv3 user authenticates with MD5, which is not FIPS-validated."
    if not groups:
        return "MANUAL_REVIEW", "No SNMPv3 group is visible in the configuration; check show snmp user."
    return "MANUAL_REVIEW" if not users else "PASS", (
        "SNMPv3 groups use auth/priv. Confirm SHA authentication with show snmp user (users are not shown in the running configuration)."
        if not users else "SNMPv3 users authenticate with SHA.")


def nd_001140(cfg: Cfg) -> Result:
    communities, groups, users = _snmp(cfg)
    if not communities and not groups and not cfg.has(r"^snmp-server\b"):
        return "NOT_APPLICABLE", "SNMP is not configured."
    if communities:
        return "FAIL", f"{len(communities)} SNMPv1/v2c community string(s) are configured; SNMPv1/v2c messages are not encrypted."
    weak = [g.group(1) for g in groups if g.group(2).lower() != "priv"]
    if weak:
        return "FAIL", "SNMPv3 group(s) without privacy (priv): " + ", ".join(weak) + "."
    if any(re.search(r"\bpriv\s+(des|3des)\b", u.group(2), re.I) for u in users):
        return "FAIL", "An SNMPv3 user encrypts with DES/3DES."
    if not groups:
        return "MANUAL_REVIEW", "No SNMPv3 group is visible in the configuration; check show snmp user."
    return ("PASS" if users else "MANUAL_REVIEW"), ("All SNMPv3 groups use priv." + ("" if users else
            " Confirm AES privacy with show snmp user."))


def nd_001150(cfg: Cfg) -> Result:
    servers = cfg.all(r"^ntp server\s+(vrf\s+\S+\s+)?(\S+)(.*)$")
    if not servers:
        return "FAIL", "No NTP server is configured."
    missing = [x for x, ok in (("ntp authenticate", cfg.has(r"^ntp authenticate\s*$")),
                               ("ntp trusted-key", cfg.has(r"^ntp trusted-key\s+\d+")),
                               ("ntp authentication-key", cfg.has(r"^ntp authentication-key\s+\d+\s+\S+"))) if not ok]
    unkeyed = [s.group(2) for s in servers if not re.search(r"\bkey\s+\d+", s.group(3))]
    if missing or unkeyed:
        return "FAIL", "NTP authentication incomplete: " + "; ".join(
            (["missing " + ", ".join(missing)] if missing else []) + ([f"{len(unkeyed)} server(s) without a key"] if unkeyed else [])) + "."
    algs = {m.group(1).lower() for m in cfg.all(r"^ntp authentication-key\s+\d+\s+(\S+)")}
    return "PASS", "NTP sources are authenticated (" + ", ".join(sorted(algs)) + ")."


def nd_001200(cfg: Cfg) -> Result:
    m = cfg.all(r"^ip ssh server algorithm mac\s+(.*)$")
    if not m:
        return "FAIL", "ip ssh server algorithm mac is not configured; the default MAC list can include hmac-sha1."
    algs = m[0].group(1).split()
    weak = [a for a in algs if not a.startswith("hmac-sha2")]
    if weak:
        return "FAIL", "SSH allows non-SHA-2 MACs: " + ", ".join(weak) + "."
    return "PASS", "SSH MACs: " + ", ".join(algs) + "."


def nd_001210(cfg: Cfg) -> Result:
    m = cfg.all(r"^ip ssh server algorithm encryption\s+(.*)$")
    if not m:
        return "FAIL", "ip ssh server algorithm encryption is not configured; the default cipher list depends on the release."
    algs = m[0].group(1).split()
    weak = [a for a in algs if not re.match(r"aes(128|192|256)-(ctr|gcm)", a)]
    if weak:
        return "FAIL", "SSH allows non-approved ciphers: " + ", ".join(weak) + "."
    return "PASS", "SSH ciphers: " + ", ".join(algs) + "."


def nd_001260(cfg: Cfg) -> Result:
    missing = [x for x in ("login on-failure log", "login on-success log") if not cfg.has(rf"^{x}\b")]
    if missing:
        return "FAIL", "Not configured: " + ", ".join(missing) + "."
    return "PASS", "Successful and failed logins are logged."


def nd_001370(cfg: Cfg) -> Result:
    servers = {m.group(1) for m in cfg.all(r"^(?:tacacs|radius) server\s+(\S+)")}
    servers |= {m.group(1) for m in cfg.all(r"^(?:tacacs-server|radius-server) host\s+(\S+)")}
    servers |= {m.group(1) for m in cfg.all(r"^\s+server(?:-private| name)?\s+(\S+)")}
    if not cfg.has(r"^aaa authentication login\s+\S+\s+.*\bgroup\b"):
        return "FAIL", "No AAA login method list uses an authentication server group."
    if len(servers) < 2:
        return "FAIL", f"{len(servers) or 'No'} authentication server{'s' if len(servers) != 1 else ''} configured; at least two are required."
    lists = {m.group(1): m.group(2) for m in cfg.all(r"^aaa authentication login\s+(\S+)\s+(.*)$")}
    local_only = []
    for h, body in cfg.blocks(r"^line\s+(con|vty)\s+\d+"):
        if h.startswith("line vty") and h not in [x for x, _, _ in _active_vty(cfg)]:
            continue
        name = next((b.split()[2] for b in body if b.startswith("login authentication ")), "default")
        methods = lists.get(name)
        if methods is not None and "group" not in methods:
            local_only.append(f"{h} (login list {name}: {methods})")
    if local_only:
        return "FAIL", "Administrative access without the authentication servers: " + "; ".join(local_only) + "."
    return "PASS", f"{len(servers)} authentication servers are configured and used for every console and VTY login."


def nd_001410(cfg: Cfg) -> Result:
    for h, body in cfg.blocks(r"^event manager applet\s+\S+"):
        if any("CONFIG_I" in b for b in body) and any(re.search(r"copy\s+(run|running-config|system:)", b) for b in body):
            return "PASS", f"EEM applet {h.split()[-1]} backs up the configuration on change."
    for _, body in cfg.blocks(r"^archive$"):
        if any(b.startswith("path ") for b in body) and any(b == "write-memory" for b in body):
            return "PASS", "archive path with write-memory saves a copy of the configuration on each save."
    return "FAIL", "No configuration backup on change (EEM applet on %SYS-5-CONFIG_I, or archive path with write-memory)."


def nd_001440(cfg: Cfg) -> Result:
    tps = cfg.blocks(r"^crypto pki trustpoint\s+\S+")
    if not tps:
        return "NOT_APPLICABLE", "No PKI trustpoint is configured."
    names = [h.split()[-1] for h, _ in tps]
    return "MANUAL_REVIEW", "Trustpoint(s) " + ", ".join(names) + " configured. Verify they enrol with an approved CA (self-signed trustpoints do not meet this)."


def nd_001450(cfg: Cfg) -> Result:
    hosts = {m.group(1) for m in cfg.all(r"^logging (?:host\s+)?(?:vrf\s+\S+\s+)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*)\b")}
    hosts |= {m.group(1) for m in cfg.all(r"^logging host\s+(?:ipv6\s+)?(?:vrf\s+\S+\s+)?(\S+)")}
    if len(hosts) >= 2:
        return "PASS", f"Logs are sent to {len(hosts)} syslog servers."
    return "FAIL", f"{len(hosts) or 'No'} syslog server{'s' if len(hosts) != 1 else ''} configured; at least two are required."


def nd_001470(cfg: Cfg) -> Result:
    return "MANUAL_REVIEW", "Confirm on Cisco's support pages that the running release is still supported."


# --------------------------------------------------------------------------- RTR checks (interface-wide; external/internal is a human call)
def _interfaces_without(cfg: Cfg, needed: str, default_on: bool, explicit_on: str | None = None) -> list[str]:
    out = []
    for name, body in cfg.interfaces():
        if name.lower().startswith(("loopback", "null", "vlan1 ")) or "shutdown" in body:
            continue
        if not any(b.startswith("ip address") and "no ip address" not in b for b in body):
            continue
        if default_on and needed not in body:
            out.append(name)
        if explicit_on and explicit_on in body:
            out.append(name)
    return out


def _external_review(found: list[str], what: str) -> Result:
    if not found:
        return "PASS", f"{what} is off on every routed interface."
    return "MANUAL_REVIEW", (f"{what} is on for {len(found)} routed interface(s): {', '.join(found[:8])}"
                             f"{' …' if len(found) > 8 else ''}. It is a finding only if any of them is external.")


def rt_000150(cfg: Cfg) -> Result:
    if cfg.has(r"^no ip gratuitous-arps\s*$"):
        return "PASS", "Gratuitous ARP is disabled (no ip gratuitous-arps)."
    return "FAIL", "no ip gratuitous-arps is not configured."


def rt_000160(cfg: Cfg) -> Result:
    on = [n for n, body in cfg.interfaces() if "ip directed-broadcast" in body]
    return ("FAIL", "IP directed broadcast is enabled on: " + ", ".join(on) + ".") if on else \
        ("PASS", "IP directed broadcast is not enabled on any interface.")


def rt_000170(cfg: Cfg) -> Result:
    return _external_review(_interfaces_without(cfg, "no ip unreachables", True), "ICMP unreachables")


def rt_000180(cfg: Cfg) -> Result:
    return _external_review(_interfaces_without(cfg, "", False, "ip mask-reply"), "ICMP mask reply")


def rt_000190(cfg: Cfg) -> Result:
    return _external_review(_interfaces_without(cfg, "no ip redirects", True), "ICMP redirects")


def rt_000230(cfg: Cfg) -> Result:
    aux = cfg.blocks(r"^line\s+aux\s+\d+")
    if not aux:
        return "NOT_APPLICABLE", "No auxiliary port is configured."
    body = aux[0][1]
    if "no exec" in body or "transport input none" in body:
        return "PASS", "The auxiliary port is disabled (no exec / transport input none)."
    return "FAIL", "The auxiliary port accepts sessions; configure no exec and transport input none unless it serves a secured modem."


def rt_000235(cfg: Cfg) -> Result:
    if cfg.has(r"^no ip cef\s*$"):
        return "FAIL", "Cisco Express Forwarding is disabled (no ip cef)."
    return "PASS", "Cisco Express Forwarding is enabled (default)."


def rt_000237(cfg: Cfg) -> Result:
    if cfg.has(r"^\s+ipv6 address\s+fec[0-9a-f]:"):
        return "FAIL", "An IPv6 site-local (FEC0::/10) address is configured."
    return "PASS", "No IPv6 site-local address is configured."


def rt_000360(cfg: Cfg) -> Result:
    if not cfg.has(r"^lldp run\s*$"):
        return "PASS", "LLDP is not enabled globally."
    return _external_review(_interfaces_without(cfg, "no lldp transmit", True), "LLDP transmit")


def rt_000370(cfg: Cfg) -> Result:
    if cfg.has(r"^no cdp run\s*$"):
        return "PASS", "CDP is disabled globally."
    return _external_review(_interfaces_without(cfg, "no cdp enable", True), "CDP")


def rt_000380(cfg: Cfg) -> Result:
    return _external_review(_interfaces_without(cfg, "no ip proxy-arp", True), "Proxy ARP")


def _bgp_each(cfg: Cfg, test: Callable[[list[str]], bool], what: str, ibgp_only: bool = False) -> Result:
    asn, peers = _bgp(cfg)
    if asn is None:
        return "NOT_APPLICABLE", "BGP is not configured."
    nbrs = _real_neighbors(peers)
    if ibgp_only:
        nbrs = [n for n in nbrs if any(s == f"remote-as {asn}" for s in _effective(peers, n))]
        if not nbrs:
            return "NOT_APPLICABLE", "No iBGP neighbor is configured."
    if not nbrs:
        return "NOT_APPLICABLE", "No BGP neighbor is configured."
    bad = [n for n in nbrs if not test(_effective(peers, n))]
    if bad:
        return "FAIL", f"{len(bad)} of {len(nbrs)} BGP neighbor(s) without {what}: {', '.join(bad[:8])}{' …' if len(bad) > 8 else ''}."
    return "PASS", f"All {len(nbrs)} BGP neighbor(s) have {what}."


def rt_000470(cfg: Cfg) -> Result:
    asn, peers = _bgp(cfg)
    if asn is None:
        return "NOT_APPLICABLE", "BGP is not configured."
    ebgp = [n for n in _real_neighbors(peers) if not any(s == f"remote-as {asn}" for s in _effective(peers, n))]
    if not ebgp:
        return "NOT_APPLICABLE", "No eBGP neighbor is configured."
    bad = [n for n in ebgp if not any(s.startswith("ttl-security hops") for s in _effective(peers, n))]
    if bad:
        return "FAIL", f"{len(bad)} of {len(ebgp)} eBGP neighbor(s) without ttl-security (GTSM): {', '.join(bad[:8])}."
    return "PASS", f"All {len(ebgp)} eBGP neighbor(s) use GTSM."


def rt_000560(cfg: Cfg) -> Result:
    return _bgp_each(cfg, lambda st: any(s.startswith("maximum-prefix") for s in st), "maximum-prefix")


def rt_000580(cfg: Cfg) -> Result:
    return _bgp_each(cfg, lambda st: any(re.match(r"update-source\s+loopback", s, re.I) for s in st),
                     "update-source Loopback", ibgp_only=True)


# --------------------------------------------------------------------------- registry
CHECKS: dict[str, Callable[[Cfg], Result]] = {
    "CISC-ND-000010": nd_000010, "CISC-ND-000090": nd_archive, "CISC-ND-000100": nd_archive, "CISC-ND-000110": nd_archive,
    "CISC-ND-000120": nd_archive, "CISC-ND-000140": nd_000140, "CISC-ND-000150": nd_000150, "CISC-ND-000160": nd_000160,
    "CISC-ND-000210": nd_000210, "CISC-ND-000280": nd_000280, "CISC-ND-000290": nd_000290, "CISC-ND-000330": nd_archive,
    "CISC-ND-000380": nd_000380, "CISC-ND-000390": nd_000380, "CISC-ND-000460": nd_000460, "CISC-ND-000470": nd_000470,
    "CISC-ND-000490": nd_000490, **{k: _common_criteria(k) for k in CC_FIELDS}, "CISC-ND-000620": nd_000620,
    "CISC-ND-000720": nd_000720, "CISC-ND-000880": nd_archive, "CISC-ND-000980": nd_000980, "CISC-ND-001000": nd_001000,
    "CISC-ND-001030": nd_001030, "CISC-ND-001130": nd_001130, "CISC-ND-001140": nd_001140, "CISC-ND-001150": nd_001150,
    "CISC-ND-001200": nd_001200, "CISC-ND-001210": nd_001210, "CISC-ND-001250": nd_archive, "CISC-ND-001260": nd_001260,
    "CISC-ND-001270": nd_archive, "CISC-ND-001370": nd_001370, "CISC-ND-001410": nd_001410, "CISC-ND-001440": nd_001440,
    "CISC-ND-001450": nd_001450, "CISC-ND-001470": nd_001470,
    "CISC-RT-000150": rt_000150, "CISC-RT-000160": rt_000160, "CISC-RT-000170": rt_000170, "CISC-RT-000180": rt_000180,
    "CISC-RT-000190": rt_000190, "CISC-RT-000230": rt_000230, "CISC-RT-000235": rt_000235, "CISC-RT-000237": rt_000237,
    "CISC-RT-000360": rt_000360, "CISC-RT-000370": rt_000370, "CISC-RT-000380": rt_000380, "CISC-RT-000470": rt_000470,
    "CISC-RT-000560": rt_000560, "CISC-RT-000580": rt_000580,
}

# STIG rules decided entirely by an existing NetAudit check; applied as default bindings when a STIG is imported.
DEFAULT_BINDINGS = {"CISC-RT-000060": ["CISCO-080"]}


def run_all(raw: str, vendor: str) -> dict[str, dict]:
    """Evaluate every built-in check for a Cisco IOS / IOS XE configuration."""
    from .parser import CISCO_IOS
    if vendor != CISCO_IOS:
        return {}
    cfg = Cfg(raw)
    out = {}
    for stig_id, fn in CHECKS.items():
        try:
            result, reason = fn(cfg)
        except Exception as exc:  # noqa: BLE001 - one broken check must not stop the audit
            result, reason = "ERROR", f"Built-in check failed: {type(exc).__name__}."
        out[stig_id] = {"result": result, "reason": reason, "version": CHECKS_VERSION}
    return out
