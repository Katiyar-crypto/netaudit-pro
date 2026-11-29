"""Sanitise configuration backups so they can be shared for testing, while staying audit-equivalent.

    python -m app.sanitize router.txt firewall.conf --out sanitised/ --key-file sanitise.key [--verify]

What is changed (consistently across every file processed with the same key file):
  * IPv4 addresses: prefix-preserving pseudonymisation. Addresses in the same subnet stay in the same subnet,
    so ACL containment, routing coverage and interface matching behave the same. The first octet is kept
    (and the private prefixes 172.16/12 and 192.168/16), so private stays private and public stays public.
    Netmasks, wildcard masks (first octet 0) and multicast/reserved addresses are kept.
  * Secrets: replaced by synthetic values of the same length and character classes, so strength checks give
    the same result. Type 7 values are re-encoded; hashes keep their format. A community string reused
    elsewhere is replaced by the same synthetic value.
  * Hostnames, domain names, usernames, descriptions, banners, SNMP location/contact, serial numbers, email
    addresses, certificate hex dumps and FortiOS names/comments.
  * IPv6 addresses keep their first 32 bits; the rest is pseudonymised.

What is not changed: commands, interface names, ACL names, VLAN numbers, software versions, models.
Review the output before sharing; sanitisation is pattern-based. `--verify` runs NetAudit on the original and
the sanitised file and reports any difference in findings, which should be none.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import sys
from collections import Counter
from pathlib import Path

from .cisco_mgmt_rules import _TYPE7_XLAT, decode_type7
from .redaction import shared_secret_values

_IPV4 = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?)(?=/\d|\s|$)")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_CERT_HEX = re.compile(r"^(\s+)([0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{2,8})+)\s*$")

# (pattern, kind) — group 1 is kept, group 2 is the secret token.
_SECRET_RULES = [
    (re.compile(r"(?i)(\b(?:password|secret|passwd)\s+(\d{1,2})\s+)(\S+)"), "typed"),
    (re.compile(r"(?i)(\b(?:password|secret|passwd)\s+)(?!\d{1,2}\s)(\S+)"), "plain"),
    (re.compile(r"(?i)(\bkey-string\s+(\d)\s+)(\S+)"), "typed"),
    (re.compile(r"(?i)(\bkey-string\s+)(?!\d\s)(\S+)"), "plain"),
    (re.compile(r"(?i)(\b(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+(?:.*\s)?)?key\s+(\d)\s+)(\S+)"), "typed"),
    (re.compile(r"(?i)(^\s*(?:server-)?key\s+(\d)\s+)(\S+)\s*$"), "typed"),
    (re.compile(r"(?i)(^\s*(?:server-)?key\s+)(?!\d\s)(\S+)\s*$"), "plain"),
    (re.compile(r"(?i)(\bmessage-digest-key\s+\d+\s+md5\s+(\d)\s+)(\S+)"), "typed"),
    (re.compile(r"(?i)(\bntp\s+authentication-key\s+\d+\s+\S+\s+)(\S+)(\s+\d+)?"), "plain"),
    (re.compile(r"(?i)(\bcrypto\s+isakmp\s+key\s+(?:\d\s+)?)(\S+)"), "plain"),
    (re.compile(r"(?i)(\bpre-shared-key\s+(?:local\s+|remote\s+)?(?:\d\s+)?)(\S+)"), "plain"),
    (re.compile(r"(?i)(\bauth\s+(?:md5|sha\S*)\s+)(\S+)"), "plain"),
    (re.compile(r"(?i)(\bpriv\s+(?:des\S*|3des|aes(?:\s+\d+)?)\s+)(\S+)"), "plain"),
    (re.compile(r"(?i)(^\s*set\s+[\w-]*(?:password|passwd|secret|psk|passphrase|pwd|private-key|auth-key|priv-key|md5-key|ppk-secret)[\w-]*\s+)(.+)$"), "forti"),
    (re.compile(r"(?i)(^\s*set\s+(?:key|ntpv3-key|radius-key|tacacs-key)\s+)(.+)$"), "forti"),
]


class Sanitizer:
    def __init__(self, key: bytes):
        self.key = key
        self.names: dict[str, str] = {}
        self.secret_map: dict[str, str] = {}

    # ------------------------------------------------------------------ primitives
    def _prf(self, *parts: str) -> bytes:
        return hmac.new(self.key, "\x1f".join(parts).encode("utf-8", "replace"), hashlib.sha256).digest()

    def tag(self, kind: str, value: str, length: int = 6) -> str:
        return self._prf("tag", kind, value).hex()[:length]

    def shape(self, value: str, salt: str = "") -> str:
        """Same length and character classes; specials kept; deterministic per value."""
        if value in self.secret_map:
            return self.secret_map[value]
        stream = b""
        i = 0
        while len(stream) < len(value) * 2:
            stream += self._prf("shape", salt, value, str(i))
            i += 1
        out = []
        for ch, b in zip(value, stream):
            if ch.islower():
                out.append("abcdefghijklmnopqrstuvwxyz"[b % 26])
            elif ch.isupper():
                out.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ"[b % 26])
            elif ch.isdigit():
                out.append("0123456789"[b % 10])
            else:
                out.append(ch)
        result = "".join(out)
        if result == value and value:
            result = result[:-1] + ("x" if result[-1] != "x" else "y")
        self.secret_map[value] = result
        return result

    def secret(self, token: str, kind: str, typ: str | None) -> str:
        if kind == "typed" and typ == "7":
            plain = decode_type7(token)
            if plain is not None:
                seed = int(token[:2])
                fake = self.shape(plain, "t7")
                return f"{seed:02d}" + "".join(f"{ord(c) ^ ord(_TYPE7_XLAT[(seed + i) % len(_TYPE7_XLAT)]):02X}" for i, c in enumerate(fake))
        if kind == "forti":
            m = re.match(r'(?i)^(ENC\s+)(\S+)(.*)$', token)
            if m:
                return m.group(1) + self.hashlike(m.group(2)) + m.group(3)
            quoted = re.match(r'^"(.*)"(.*)$', token)
            if quoted:
                return f'"{self.shape(quoted.group(1))}"{quoted.group(2)}'
            return self.shape(token)
        if token.startswith("$") or (kind == "typed" and typ in ("5", "8", "9")):
            return self.hashlike(token)
        return self.shape(token)

    def hashlike(self, value: str) -> str:
        alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        stream = b"".join(self._prf("hash", value, str(i)) for i in range(len(value) // 32 + 2))
        return "".join(ch if ch in "$=" else alphabet[b % len(alphabet)] for ch, b in zip(value, stream))

    def ip(self, text: str) -> str:
        try:
            addr = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        v = int(addr)
        first = v >> 24
        if first == 0 or first >= 224 or first == 127 or self._is_netmask(v):
            return text
        keep = 8
        if addr in ipaddress.IPv4Network("172.16.0.0/12"):
            keep = 12
        elif addr in ipaddress.IPv4Network("192.168.0.0/16"):
            keep = 16
        elif addr in ipaddress.IPv4Network("169.254.0.0/16"):
            keep = 16
        out = v
        for bit in range(keep, 32):
            prefix = format(v >> (32 - bit), f"0{bit}b")
            if self._prf("ip4", prefix)[0] & 1:
                out ^= 1 << (31 - bit)
        return str(ipaddress.IPv4Address(out))

    @staticmethod
    def _is_netmask(v: int) -> bool:
        inv = (~v) & 0xFFFFFFFF
        return v != 0 and (inv & (inv + 1)) == 0 and (v >> 24) >= 128

    def ip6(self, text: str) -> str:
        try:
            addr = ipaddress.IPv6Address(text)
        except ValueError:
            return text
        if addr.is_link_local or addr.is_loopback or addr.is_multicast or int(addr) == 0:
            return text
        v = int(addr)
        low = int.from_bytes(self._prf("ip6", str(addr))[:12], "big")
        return ipaddress.IPv6Address((v >> 96 << 96) | low).compressed

    def name(self, kind: str, value: str) -> str:
        key = f"{kind}:{value}"
        if key not in self.names:
            self.names[key] = f"{kind.upper()}-{self.tag(kind, value).upper()}"
        return self.names[key]

    # ------------------------------------------------------------------ file
    def sanitize(self, text: str) -> str:
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        communities = shared_secret_values(text)
        renames: dict[str, str] = {}
        for line in lines:
            m = re.match(r"^\s*hostname\s+(\S+)", line) or re.match(r'(?i)^\s*set\s+hostname\s+"?([^"\s]+)', line)
            if m:
                renames[m.group(1)] = self.name("host", m.group(1))
            m = re.match(r"^\s*username\s+(\S+)", line)
            if m:
                renames[m.group(1)] = self.name("user", m.group(1)).lower()
            m = re.match(r"(?i)^\s*ip\s+domain[\s-]name\s+(\S+)", line)
            if m:
                renames[m.group(1)] = f"site-{self.tag('domain', m.group(1))}.example"
        secrets = {value: self.shape(value) for value in communities}   # replaced as substrings, like report masking
        out, in_banner, delim, in_forti_names = [], False, "", None
        for line in lines:
            if in_banner:
                if delim in line:
                    in_banner = False
                    out.append(delim)
                else:
                    out.append("Sanitised banner text" if line.strip() else line)
                continue
            m = re.match(r"(?i)^(\s*banner\s+\S+\s+)(\^C|\S)(.*)$", line)
            if m:
                d, rest = m.group(2), m.group(3)
                if d in rest:
                    out.append(f"{m.group(1)}{d}Sanitised banner text{d}")
                else:
                    out.append(f"{m.group(1)}{d}" + ("Sanitised banner text" if rest.strip() else ""))
                    in_banner, delim = True, d
                continue
            line = self._line(line, renames, secrets)
            out.append(line)
        return "\n".join(out)

    def _line(self, line: str, renames: dict[str, str], secrets: dict[str, str]) -> str:
        if _CERT_HEX.match(line) and not re.search(r"\b(?:permit|deny|interface|ip)\b", line):
            m = _CERT_HEX.match(line)
            return m.group(1) + re.sub(r"[0-9A-Fa-f]", "0", m.group(2))
        for rx, kind in _SECRET_RULES:
            def repl(m, kind=kind):
                if kind == "typed":
                    return m.group(1) + self.secret(m.group(3), kind, m.group(2))
                suffix = m.group(3) if m.re.groups >= 3 and m.group(3) else ""
                return m.group(1) + self.secret(m.group(2), kind, None) + suffix
            line = rx.sub(repl, line)
        line = re.sub(r"(?i)^(\s*description\s+)(.+)$", lambda m: m.group(1) + f"desc-{self.tag('desc', m.group(2))}", line)
        line = re.sub(r'(?i)^(\s*set\s+(?:description|comments|comment|alias|contact-info|location)\s+)(.+)$',
                      lambda m: m.group(1) + f'"desc-{self.tag("desc", m.group(2))}"', line)
        line = re.sub(r"(?i)^(\s*snmp-server\s+(?:location|contact)\s+)(.+)$", lambda m: m.group(1) + "sanitised", line)
        line = re.sub(r"(?i)(\blicense\s+udi\s+pid\s+\S+\s+sn\s+)(\S+)", lambda m: m.group(1) + self.shape(m.group(2), "sn"), line)
        line = re.sub(r"(?i)(\bSN:\s*)(\S+)", lambda m: m.group(1) + self.shape(m.group(2), "sn"), line)
        line = re.sub(r"(?i)(\bset\s+(?:serial-number|sn)\s+)(\S+)", lambda m: m.group(1) + self.shape(m.group(2), "sn"), line)
        for old, new in sorted(secrets.items(), key=lambda kv: -len(kv[0])):
            line = line.replace(old, new)
        for old, new in sorted(renames.items(), key=lambda kv: -len(kv[0])):
            if old and old in line:
                line = re.sub(rf"(?<![\w-]){re.escape(old)}(?![\w-])", new, line) if old.replace("-", "").replace("_", "").isalnum() else line.replace(old, new)
        line = _EMAIL.sub(lambda m: f"user-{self.tag('mail', m.group(0))}@example.com", line)
        line = _IPV4.sub(lambda m: self.ip(m.group(1)), line)
        line = _IPV6.sub(lambda m: self.ip6(m.group(1)), line)
        return line


def load_key(path: Path) -> bytes:
    if path.exists():
        return base64.b64decode(path.read_text().strip())
    key = os.urandom(32)
    path.write_text(base64.b64encode(key).decode() + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def verify(original: str, sanitised: str, name: str) -> list[str]:
    from .parser import parse_config
    from .rules import audit_config
    a = audit_config(parse_config(original, name))
    b = audit_config(parse_config(sanitised, name))
    ca, cb = Counter((f.rule_id, f.severity) for f in a), Counter((f.rule_id, f.severity) for f in b)
    problems = [f"{rid} {sev}: original {ca[(rid, sev)]}, sanitised {cb[(rid, sev)]}" for rid, sev in sorted(set(ca) | set(cb)) if ca[(rid, sev)] != cb[(rid, sev)]]
    return problems


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.sanitize", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("files", nargs="+")
    p.add_argument("--out", default="sanitised")
    p.add_argument("--key-file", default="sanitise.key", help="reuse the same key for files from one network (keep it private)")
    p.add_argument("--verify", action="store_true", help="check that NetAudit gives the same findings before and after")
    args = p.parse_args(argv)
    s = Sanitizer(load_key(Path(args.key_file)))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    failed = 0
    for i, f in enumerate(args.files, 1):
        text = Path(f).read_bytes().decode("utf-8", errors="replace")
        clean = s.sanitize(text)
        target = out / f"sanitised-{i:03d}{Path(f).suffix or '.txt'}"
        target.write_text(clean, encoding="utf-8")
        line = f"{f} -> {target}"
        if args.verify:
            problems = verify(text, clean, Path(f).name)
            line += "  findings identical" if not problems else "  FINDINGS DIFFER: " + "; ".join(problems[:5])
            failed += bool(problems)
        print(line)
    print(f"Review the files before sharing. Keep {args.key_file} private; it links sanitised names to real ones.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
