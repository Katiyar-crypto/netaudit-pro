"""Credential redaction for configuration text shown in findings, reports and diffs.

Redaction is applied to every finding's evidence, to custom-check evidence and
to configuration comparison output. It is pattern based and therefore best
effort: it must not be treated as a guarantee that a configuration is safe to
share. Patterns cover Cisco IOS/IOS XE, ASA, NX-OS and FortiOS syntax.
"""
from __future__ import annotations

import re

MASK = "<REDACTED>"

# Each pattern keeps group 1 (the keyword context) and replaces the secret.
# Words that follow "password" in policy statements, not secret values ("no password strength-check",
# "set system login password minimum-length 12", "password encryption aes", "password-policy ...").
_NOT_A_SECRET = (r"(?!(?:strength-check|encryption|policy|minimum-length|maximum-length|min-length|format|complexity|"
                 r"change-type|minimum-changes|minimum-character-classes|minimum-[a-z-]+|maximum-[a-z-]+|history|lifetime|"
                 r"expiration|prompt|requirements|aging|reuse|is|was|not|for|of|required|enabled|disabled|length|found|configured|present|missing|"
                 r"defined|statement|set\s+to)\b)")

_LINE_PATTERNS: list[re.Pattern] = [
    # Hash-type words before the value (EOS "secret sha512 $6$...", ASA "password ... pbkdf2").
    re.compile(r"(?i)(\b(?:password|secret)\s+(?:sha512|sha256|md5|nt-encrypted)\s+)\S+"),
    # Cisco: password/secret with optional type digit (0,5,6,7,8,9) — users, enable, line, BGP neighbour, etc.
    re.compile(r"(?i)(\b(?:password|secret|passwd)\s+(?:\d{1,2}\s+)?)" + _NOT_A_SECRET + r"(?!<REDACTED>)\S+"),
    # Junos: hashed passwords and $9$ reversible secrets anywhere on a line; SNMP community names.
    re.compile(r'(?i)(\bencrypted-password\s+)"?[^"\s;]+"?'),
    re.compile(r'(^|\s)"?\$9\$[^"\s;]*"?'),
    re.compile(r"(?i)(\bset\s+snmp\s+community\s+)\S+"),
    # PAN-OS: set statements and XML elements holding secrets; '-AQ==' encrypted values.
    re.compile(r"(?i)(\b(?:phash|snmp-community-string|authpwd|privpwd|auth-password|priv-password|community-string|passphrase)\s+)"
               r"(?!(?:lifetime|warntime|gracetime|expiration-time|length|max-length|min-length)\b)\S+"),
    re.compile(r"(?i)(<(?:phash|password|key|secret|community-string|snmp-community-string|authpwd|privpwd|auth-password|priv-password|passphrase|private-key)>)[^<]*"),
    re.compile(r"(^|\s)-AQ==\S*"),
    # ASA: community string inside an snmp-server host line.
    re.compile(r"(?i)(\bsnmp-server\s+host\s+.*\bcommunity\s+)(?!<REDACTED>)\S+"),
    # Key strings / server keys / generic "key 7 xxx" lines.
    re.compile(r"(?i)(\bkey-string\s+(?:\d\s+|password\s+)?)\S+"),
    re.compile(r"(?i)(\b(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+(?:.*\s)?)?key\s+(?:\d\s+)?)\S+"),
    re.compile(r"(?i)(^\s*(?:server-)?key\s+(?:\d\s+)?)\S+\s*$"),
    re.compile(r"(?i)(\bmessage-digest-key\s+\d+\s+md5\s+(?:\d\s+)?)\S+"),
    # NTP keys. IOS: '<id> md5 <key> [7]'; EOS/NX-OS: '<id> <alg> [0|7|8a] <key>'; Junos: '<id> type <alg> value <key>'.
    re.compile(r"(?i)(\bntp\s+authentication-key\s+\d+\s+(?!type\b)[\w-]+\s+(?:(?:0|7|8a)\s+(?=\S))?)(?!<REDACTED>)\S+"),
    re.compile(r"(?i)(\bauthentication-key\s+\d+\s+type\s+\S+\s+value\s+)(?!<REDACTED>)\S+"),
    re.compile(r"(?i)^((?!.*\bntp\s+authentication-key\b).*?\bauthentication-key\s+(?!\d+\s+type\b)(?:\d+\s+md5\s+)?(?:\d\s+)?)(?!<REDACTED>)\S+"),
    re.compile(r"(?i)(\bcrypto\s+isakmp\s+key\s+(?:\d\s+)?)\S+"),
    re.compile(r"(?i)(\bpre-shared-key\s+(?:local\s+|remote\s+)?(?:\d\s+)?)\S+"),
    re.compile(r"(?i)(\b(?:wpa-psk|psk)\s+(?:ascii|hex)?\s*(?:\d\s+)?)\S+"),
    re.compile(r"(?i)(\bsnmp-server\s+community\s+)\S+"),
    re.compile(r"(?i)(\bsnmp-server\s+host\s+\S+(?:\s+(?:informs|traps|version\s+\S+|vrf\s+\S+))*\s+)(?!version\b)\S+"),
    # SNMPv3 user auth / priv pass-phrases.
    re.compile(r"(?i)(\bauth\s+(?:md5|sha\S*)\s+)\S+"),
    re.compile(r"(?i)(\bpriv\s+(?:des\S*|3des|aes(?:\s+\d+)?)\s+)\S+"),
    # ASA specific
    re.compile(r"(?i)(\bikev[12]\s+(?:local|remote)-authentication\s+pre-shared-key\s+)\S+"),
    # FortiOS "set <something-secret> value".
    re.compile(r"(?i)(^\s*set\s+[\w-]*(?:password|passwd|secret|psk|passphrase|pwd|community|private-key|"
               r"auth-key|priv-key|key-string|md5-key|ppk-secret)[\w-]*\s+).+$"),
    re.compile(r"(?i)(^\s*set\s+(?:key|ntpv3-key|radius-key|tacacs-key)\s+).+$"),
]

_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY)-----")
_PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")


def redact_line(line: str) -> str:
    value = str(line).rstrip("\r\n")
    if _PEM_BEGIN.search(value):
        return value[: _PEM_BEGIN.search(value).start()] + MASK
    for pattern in _LINE_PATTERNS:
        value = pattern.sub(lambda m: m.group(1) + MASK, value)
    return value


def redact_lines(lines) -> list[str]:
    """Stateful redaction: also suppresses multi-line PEM private keys and FortiOS SNMP community names."""
    out: list[str] = []
    in_pem = False
    in_fortios_snmp_community = False
    depth = 0
    for raw in lines:
        line = str(raw).rstrip("\r\n")
        stripped = line.strip()
        if in_pem:
            out.append("<REDACTED private key material>" if stripped else line)
            if _PEM_END.search(line):
                in_pem = False
            continue
        if _PEM_BEGIN.search(line):
            out.append(redact_line(line))
            in_pem = not _PEM_END.search(line)
            continue
        low = stripped.lower()
        if low == "config system snmp community":
            in_fortios_snmp_community, depth = True, 0
        elif in_fortios_snmp_community:
            if low.startswith("config "):
                depth += 1
            elif low == "end":
                if depth == 0:
                    in_fortios_snmp_community = False
                else:
                    depth -= 1
            elif depth == 0 and re.match(r"(?i)^set\s+name\s+", stripped):
                out.append(re.sub(r"(?i)(set\s+name\s+).+$", lambda m: m.group(1) + MASK, line))
                continue
        out.append(redact_line(line))
    return out


def redact_text(text: str) -> str:
    return "\n".join(redact_lines(text.replace("\r\n", "\n").replace("\r", "\n").split("\n")))


# --------------------------------------------------------------------------- reused shared secrets
# Administrators sometimes reuse an SNMP community string as an SNMPv3 group, view or user name, or elsewhere.
# Line patterns only mask the value where it is defined, so every other occurrence is masked by value.
_COMMUNITY_DEF = re.compile(r"(?im)^\s*snmp-server\s+community\s+(\S+)")
_HOST_COMMUNITY = re.compile(r"(?im)^\s*snmp-server\s+host\s+\S+((?:\s+(?:informs|traps|vrf\s+\S+))*)(?:\s+version\s+(1|2c))?\s+(\S+)")
_FORTI_COMMUNITY = re.compile(r"(?is)config\s+system\s+snmp\s+community(.*?)\n\s*end\b")
_MIN_SECRET_LEN = 4


def shared_secret_values(text: str) -> list[str]:
    """Secret values defined in the configuration whose reuse elsewhere must also be masked (longest first)."""
    values: set[str] = set()
    values.update(m.group(1) for m in _COMMUNITY_DEF.finditer(text))
    for m in _HOST_COMMUNITY.finditer(text):
        if m.group(2):                      # explicit version 1/2c: the last token is a community string
            values.add(m.group(3))
    for block in _FORTI_COMMUNITY.finditer(text):
        values.update(v.strip('"') for v in re.findall(r'(?im)^\s*set\s+name\s+(.+?)\s*$', block.group(1)))
    # Junos (set and hierarchical), PAN-OS (set and XML) and ASA host-line community strings.
    values.update(re.findall(r"(?im)^\s*set\s+snmp\s+community\s+\"?([^\s\"]+)", text))
    for block in re.finditer(r"(?ims)^snmp\s*\{(.*?)^\}", text):
        values.update(re.findall(r"(?im)^\s*community\s+\"?([^\s\";{]+)\"?\s*[{;]", block.group(1)))
    values.update(re.findall(r"(?i)snmp-community-string\s+\"?([^\s\"<]+)", text))
    values.update(re.findall(r"(?i)<snmp-community-string>\s*([^<\s]+)\s*<", text))
    values.update(re.findall(r"(?im)^\s*snmp-server\s+host\s+.*\bcommunity\s+(\S+)", text))
    return sorted((v for v in values if len(v) >= _MIN_SECRET_LEN and v != MASK and "REDACTED" not in v), key=len, reverse=True)


def mask_values(text: str, values: list[str]) -> str:
    if not text or not values:
        return text
    for v in values:
        if v in text:
            text = text.replace(v, MASK)
    return text


def redact_config(text: str) -> list[str]:
    """Redact a whole configuration: line patterns, PEM keys, FortiOS community names and reused secrets."""
    values = shared_secret_values(text)
    return [mask_values(line, values) for line in redact_lines(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"))]
