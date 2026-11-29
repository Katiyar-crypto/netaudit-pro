"""Offline vulnerability intelligence: signed bundles, version grammars and conservative matching.

A bundle is a ZIP built on a connected machine (`python -m app.intel_builder`) and imported here:

    manifest.json      {"schema": "netaudit-intel/1", "bundle_version", "created_at", "builder", "signer_key_id",
                        "files": {"data/vulnerabilities.jsonl": "<sha256>", ...}, "sources": [...]}
    manifest.sig       base64 Ed25519 signature of manifest.json (exact bytes)
    data/vulnerabilities.jsonl   one advisory/CVE record per line

Matching rules (never a guess):
  * Cisco IOS, IOS XE, ASA and NX-OS: the device's exact version must be listed. Trains are not ordered.
  * FortiOS: numeric ranges as published.
  * A version that cannot be read gives `manual_review`, never a match.
  * `affected` additionally requires every declared prerequisite check to evaluate true; records without
    machine-readable prerequisites stay `potentially_affected` ("version affected; feature use not verified").
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from .parser import CISCO_IOS, FORTIGATE

SCHEMA = "netaudit-intel/1"
MAX_BUNDLE_BYTES = 200 * 1024 * 1024
MAX_RECORDS = 500_000
OS_FAMILIES = ("ios", "ios-xe", "asa", "nx-os", "fortios", "junos", "pan-os", "eos")
# Families matched on exact versions first. Classic IOS trains cannot be ordered, so IOS bundles carry exact versions only.
# ASA interim builds and NX-OS releases order within a train (version_key), so NVD ranges are accepted for them since v2.4,
# but a range hit is never reported above "potentially affected" and asks for confirmation in Cisco's Software Checker.
EXACT_FAMILIES = {"ios", "asa", "nx-os"}
RANGES_REFUSED = {"ios"}


class BundleError(ValueError):
    pass


# --------------------------------------------------------------------------- keys and signatures
def key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def generate_keypair() -> tuple[str, str, str]:
    """Return (private PEM, public base64, key id)."""
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pem, base64.b64encode(raw).decode(), key_id(raw)


def parse_public_key(value: str) -> tuple[Ed25519PublicKey, str]:
    try:
        raw = base64.b64decode(value.strip(), validate=True)
        if len(raw) != 32:
            raise ValueError
        return Ed25519PublicKey.from_public_bytes(raw), key_id(raw)
    except Exception as exc:  # noqa: BLE001
        raise BundleError("The public key must be the base64 Ed25519 key printed by 'keygen'.") from exc


def sign_bundle(private_pem: str, manifest: dict, files: dict[str, bytes]) -> bytes:
    private = serialization.load_pem_private_key(private_pem.encode(), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise BundleError("Signing key must be Ed25519.")
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    manifest = {**manifest, "schema": SCHEMA, "signer_key_id": key_id(raw),
                "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    signature = base64.b64encode(private.sign(manifest_bytes))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", manifest_bytes)
        z.writestr("manifest.sig", signature)
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


@dataclass
class VerifiedBundle:
    manifest: dict
    records: list[dict]
    sha256: str
    signer_key_id: str


def verify_bundle(data: bytes, trusted: dict[str, str]) -> VerifiedBundle:
    """`trusted` maps key id -> base64 public key. Any failure rejects the whole bundle."""
    if len(data) > MAX_BUNDLE_BYTES:
        raise BundleError("Bundle is larger than 200 MB.")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise BundleError("Not a ZIP file.") from exc
    names = set(z.namelist())
    if any(n.startswith("/") or ".." in n.split("/") for n in names):
        raise BundleError("Bundle contains unsafe paths.")
    if not {"manifest.json", "manifest.sig"} <= names:
        raise BundleError("manifest.json or manifest.sig is missing.")
    manifest_bytes = z.read("manifest.json")
    try:
        manifest = json.loads(manifest_bytes)
    except json.JSONDecodeError as exc:
        raise BundleError("manifest.json is not valid JSON.") from exc
    if manifest.get("schema") != SCHEMA:
        raise BundleError(f"Unsupported bundle schema {manifest.get('schema')!r}.")
    signer = manifest.get("signer_key_id", "")
    if signer not in trusted:
        raise BundleError(f"Bundle is signed by key {signer or '(none)'}, which is not in the trusted keys.")
    public, _ = parse_public_key(trusted[signer])
    try:
        public.verify(base64.b64decode(z.read("manifest.sig")), manifest_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise BundleError("Signature verification failed: the bundle was modified or signed with another key.") from exc
    files = manifest.get("files") or {}
    if "data/vulnerabilities.jsonl" not in files:
        raise BundleError("The manifest does not list data/vulnerabilities.jsonl.")
    for name, digest in files.items():
        if name not in names:
            raise BundleError(f"{name} is listed in the manifest but missing.")
        if hashlib.sha256(z.read(name)).hexdigest() != digest:
            raise BundleError(f"{name} does not match its SHA-256 in the manifest.")
    extra = names - set(files) - {"manifest.json", "manifest.sig"}
    if extra:
        raise BundleError("Bundle contains files not covered by the signature: " + ", ".join(sorted(extra)))
    records = []
    for i, line in enumerate(z.read("data/vulnerabilities.jsonl").decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(validate_record(json.loads(line)))
        except (json.JSONDecodeError, BundleError) as exc:
            raise BundleError(f"Record on line {i} is invalid: {exc}") from exc
        if len(records) > MAX_RECORDS:
            raise BundleError("Too many records.")
    return VerifiedBundle(manifest, records, hashlib.sha256(data).hexdigest(), signer)


def validate_record(r: dict) -> dict:
    if not isinstance(r, dict) or not re.fullmatch(r"[A-Za-z0-9._:\-]{3,80}", str(r.get("id", ""))):
        raise BundleError("record id missing or malformed")
    affected = r.get("affected")
    if not isinstance(affected, list) or not affected:
        raise BundleError("record has no affected entries")
    for a in affected:
        if a.get("os_family") not in OS_FAMILIES:
            raise BundleError(f"unknown os_family {a.get('os_family')!r}")
        if a["os_family"] in RANGES_REFUSED and a.get("ranges"):
            raise BundleError("Classic IOS accepts exact versions only")
        if not a.get("versions") and not a.get("ranges"):
            raise BundleError("affected entry needs versions or ranges")
    clean = {
        "id": r["id"], "source": str(r.get("source", ""))[:40], "title": str(r.get("title", ""))[:300],
        "summary": str(r.get("summary", ""))[:2000], "published": str(r.get("published", ""))[:40],
        "cvss_score": float(r["cvss_score"]) if r.get("cvss_score") is not None else None,
        "cvss_vector": str(r.get("cvss_vector", ""))[:200], "severity": str(r.get("severity", ""))[:20],
        "kev": bool(r.get("kev")), "kev_added": str(r.get("kev_added", ""))[:20],
        "cves": [str(x)[:30] for x in r.get("cves", [])][:50], "advisory_ids": [str(x)[:80] for x in r.get("advisory_ids", [])][:20],
        "references": [str(x)[:300] for x in r.get("references", []) if str(x).startswith("https://")][:20],
        "affected": [{"os_family": a["os_family"], "versions": [str(v)[:40] for v in a.get("versions", [])][:5000],
                      "ranges": [{k: (str(v)[:40] if k in ("start", "end") else bool(v)) for k, v in rg.items()
                                  if k in ("start", "end", "start_inclusive", "end_inclusive")} for rg in a.get("ranges", [])][:200]}
                     for a in affected],
        "fixed": {k: [str(v)[:40] for v in vs][:200] for k, vs in (r.get("fixed") or {}).items() if k in OS_FAMILIES},
        "prerequisites": [str(p)[:80] for p in r.get("prerequisites", [])][:20],
        "epss": _unit(r.get("epss")), "epss_percentile": _unit(r.get("epss_percentile")),
        "vulncheck_kev": bool(r.get("vulncheck_kev")),
        "exploits": sorted({str(x) for x in (r.get("exploits") or []) if str(x) in EXPLOIT_SOURCES}),
    }
    return clean


def _unit(v) -> float | None:
    """A probability or percentile in [0, 1], or None."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return round(f, 5) if 0.0 <= f <= 1.0 else None


# Exploit-likelihood chaining: (KEV or EPSS >= threshold) and CVSS >= threshold. Thresholds from "Vulnerability Management
# Chaining" (arXiv 2506.01220): EPSS 0.088, where efficiency and coverage intersect, and CVSS 7.0. See docs/RESEARCH.md.
EXPLOIT_SOURCES = {"exploit-db", "metasploit", "nuclei", "poc-github"}
WEAPONIZED = {"metasploit", "nuclei"}      # ready-to-run attack modules, not just proof-of-concept code
EPSS_THRESHOLD = 0.088
CVSS_THRESHOLD = 7.0
EXPLOIT_CLASSES = ("Critical", "High", "Monitor", "Defer")


def exploit_class(kev: bool, epss: float | None, cvss: float | None, vulncheck_kev: bool = False,
                  exploits: list | tuple = ()) -> tuple[str, str]:
    """Return (class, reason). Known exploitation (CISA KEV or VulnCheck KEV) is confirmed evidence; EPSS estimates the
    chance of exploitation in the next 30 days; a Metasploit module or Nuclei template is a ready-made attack and counts
    as likely exploitation too. A missing CVSS score is not treated as low: the exploitation signal alone decides."""
    known = kev or vulncheck_kev
    weapon = sorted(set(exploits or ()) & WEAPONIZED)
    likely = (epss is not None and epss >= EPSS_THRESHOLD) or bool(weapon)
    severe = cvss is None or cvss >= CVSS_THRESHOLD
    cv = "CVSS not given" if cvss is None else f"CVSS {cvss:g}"
    ep = "no EPSS score" if epss is None else f"EPSS {epss:.3f}"
    known_txt = "known exploited (CISA KEV)" if kev else "known exploited (VulnCheck KEV)"
    likely_txt = (f"{ep} is at or above {EPSS_THRESHOLD}" if epss is not None and epss >= EPSS_THRESHOLD
                  else f"a public attack module exists ({', '.join(WEAPON_NAMES[w] for w in weapon)})")
    if known and severe:
        return "Critical", f"{known_txt} and {cv}"
    if likely and severe:
        return "High", f"{likely_txt} and {cv}"
    if known or likely:
        return "Monitor", f"{known_txt if known else likely_txt}, but {cv} is below {CVSS_THRESHOLD:g}"
    return "Defer", f"not known exploited, no public attack module, and {ep} is below {EPSS_THRESHOLD}"


WEAPON_NAMES = {"metasploit": "Metasploit", "nuclei": "Nuclei", "exploit-db": "Exploit-DB", "poc-github": "proof of concept on GitHub"}


# ----------------------------------------------------------------------------- software lifecycle
def release_cycle(family: str, version: str) -> str | None:
    """'17.6' for IOS XE 17.06.06a, '7.2' for FortiOS 7.2.8, '10.2' for PAN-OS 10.2.4-h4."""
    v = normalise(family, version or "") or (version or "")
    m = re.match(r"(\d+)\.(\d+)", v)
    return f"{int(m.group(1))}.{int(m.group(2))}" if m else None


def lifecycle_status(family: str, version: str, lifecycle: dict | None, today: str) -> dict | None:
    """Where a release stands in the vendor's support lifecycle, from the bundle's signed endoflife.date data."""
    rows = ((lifecycle or {}).get("products") or {}).get(family) or []
    cycle = release_cycle(family, version)
    row = next((r for r in rows if str(r.get("cycle")) == cycle), None)
    if not row:
        return None
    sec, mnt = row.get("security_end"), row.get("maintenance_end")
    passed = lambda d: d is True or (isinstance(d, str) and d <= today)
    soon = isinstance(sec, str) and not passed(sec) and sec <= _add_days(today, 183)
    status = "unsupported" if passed(sec) else "ending_soon" if soon else "maintenance_ended" if passed(mnt) else "supported"
    supported = [r for r in rows if not passed(r.get("security_end")) and r.get("release_date") and str(r.get("release_date")) <= today]
    supported.sort(key=lambda r: (bool(r.get("lts")), [int(x) for x in str(r["cycle"]).split(".") if x.isdigit()]), reverse=True)
    return {"cycle": cycle, "status": status, "security_end": sec, "maintenance_end": mnt, "official": bool(row.get("official", True)),
            "link": row.get("link", ""), "lts": bool(row.get("lts")),
            "upgrade_to": [{"cycle": r["cycle"], "lts": bool(r.get("lts")), "security_end": r.get("security_end")} for r in supported[:6]]}


def validate_lifecycle(data) -> dict | None:
    """Keep only well-formed lifecycle rows from a bundle manifest (it is signed, but stored data stays bounded)."""
    if not isinstance(data, dict) or not isinstance(data.get("products"), dict):
        return None
    ok_date = lambda v: v if (isinstance(v, bool) or (isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v))) else None
    products = {}
    for fam, rows in data["products"].items():
        if fam not in OS_FAMILIES or not isinstance(rows, list):
            continue
        products[fam] = [{"cycle": str(r.get("cycle", ""))[:20], "release_date": ok_date(r.get("release_date")),
                          "maintenance_end": ok_date(r.get("maintenance_end")), "security_end": ok_date(r.get("security_end")),
                          "lts": bool(r.get("lts")), "official": bool(r.get("official", True)),
                          "link": str(r.get("link", ""))[:300] if str(r.get("link", "")).startswith("https://") else ""}
                         for r in rows[:200] if isinstance(r, dict) and re.fullmatch(r"\d+\.\d+", str(r.get("cycle", "")))]
    return {"source": str(data.get("source", ""))[:100], "retrieved_at": str(data.get("retrieved_at", ""))[:40], "products": products} if products else None


def _add_days(day: str, n: int) -> str:
    from datetime import date, timedelta
    return (date.fromisoformat(day) + timedelta(days=n)).isoformat()


# --------------------------------------------------------------------------- version grammars
def device_os(vendor: str, facts: dict) -> tuple[str | None, str | None, str]:
    """Return (os_family, normalised exact version or None, note)."""
    facts = facts or {}
    if vendor == CISCO_IOS:
        family = "ios-xe" if "xe" in str(facts.get("os_name", "")).lower() else "ios"
        candidate = facts.get("os_build") or facts.get("os_version") or ""
        version = normalise(family, candidate)
        if family == "ios-xe" and version and version.count(".") < 2:
            return family, None, f"Only the release train ({candidate}) is in the configuration; the exact build is needed."
        if family == "ios" and version and "(" not in version:
            return family, None, f"Only the release train ({candidate}) is in the configuration; the exact release is needed."
        return family, version, "" if version else "Software version not found in the configuration."
    if vendor == FORTIGATE:
        text = " ".join(str(facts.get(k) or "") for k in ("os_version", "os_build"))
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
        return "fortios", (".".join(m.groups()) if m else None), "" if m else "FortiOS version not found in the configuration."
    pack_family = {"Cisco ASA": "asa", "Cisco NX-OS": "nx-os", "Juniper Junos": "junos", "Palo Alto PAN-OS": "pan-os", "Arista EOS": "eos"}.get(vendor)
    if pack_family:
        raw_version = str(facts.get("os_build") or facts.get("os_version") or "")
        if pack_family == "pan-os" and facts.get("os_version_note"):
            return pack_family, None, ("Only the PAN-OS release is in the configuration file, not the hotfix level. "
                                       "Add the 'show system info' output (sw-version) to the file to match vulnerabilities.")
        version = normalise(pack_family, raw_version)
        return pack_family, version, "" if version else f"{vendor} software version not found in the configuration."
    return None, None, ""


def normalise(family: str, version: str) -> str | None:
    v = str(version or "").strip().lower()
    if not v:
        return None
    if family == "ios-xe":
        m = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?([a-z]{0,2})", v)
        if not m:
            return None
        parts = [str(int(p)) for p in m.groups()[:3] if p is not None]
        return ".".join(parts) + m.group(4)
    if family == "asa":                     # 9.16(4)19 and 9.16.4.19 are the same build
        m = re.fullmatch(r"(\d+)\.(\d+)\((\d+)\)(\d*)", v)
        if m:
            return ".".join(x for x in m.groups() if x)
        return v if re.fullmatch(r"[0-9][0-9a-z.()\-]*", v) else None
    if family == "nx-os":                   # image file names use dots: nxos.9.2.3.bin is 9.2(3), 10.3.4a is 10.3(4a)
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+[a-z]?)", v)
        if m:
            return f"{m.group(1)}.{m.group(2)}({m.group(3)})"
        return v if re.fullmatch(r"[0-9][0-9a-z.()\-]*", v) else None
    if family == "ios":
        return v if re.fullmatch(r"[0-9][0-9a-z.()\-]*", v) else None
    if family == "junos":                   # 21.4R3-S5.4 -> 21.4r3-s5 (the trailing build number is not part of the release)
        m = re.fullmatch(r"(\d+\.\d+(?:[a-z]\d+(?:-[a-z]\d+)*)?(?:-evo)?)(?:\.\d+)?", v)
        return m.group(1) if m else None
    if family == "pan-os":
        m = re.fullmatch(r"(\d+\.\d+(?:\.\d+)?(?:-h\d+)?)", v.replace("_", "-"))
        return m.group(1) if m else None
    if family == "eos":
        return v if re.fullmatch(r"\d+\.\d+(?:\.\d+)*[a-z]*", v) else None
    if family == "fortios":
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", v)
        return ".".join(m.groups()) if m else None
    return None


def _num(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def version_key(family: str, v: str) -> tuple:
    """Sortable key. IOS XE: 17.6 < 17.6.6 < 17.6.6a < 17.6.7 (rebuild letters sort after the base release)."""
    if family == "ios-xe":
        m = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?([a-z]{0,2})", normalise("ios-xe", v) or "")
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0), m.group(4))
    if family == "asa":                     # 9.16 < 9.16.4 < 9.16.4.19 < 9.18.1 (every component counts)
        nums = [int(x) for x in re.findall(r"\d+", normalise("asa", v) or v)]
        return tuple(nums + [0] * (4 - len(nums)))[:6] + ("",)
    if family == "nx-os":                   # 7.3 < 7.3(1) < 7.3(1)d1(1) < 7.3(8)d1(1) < 8.1; train letters sort after the base
        m = re.fullmatch(r"(\d+)\.(\d+)(?:\((\d+)([a-z]?)\))?(?:([a-z]+)(\d*)(?:\((\d+)([a-z]?)\))?)?", normalise("nx-os", v) or "")
        if m:
            g = m.groups()
            return (int(g[0]), int(g[1]), int(g[2] or 0), g[3] or "", g[4] or "", int(g[5] or 0), int(g[6] or 0), g[7] or "")
    if family in ("junos", "pan-os", "eos"):
        # Token order: numbers compare numerically, letters sort before numbers (21.4 < 21.4R3 < 21.4R3-S5 < 21.4R4).
        norm = normalise(family, v) or v.lower()
        return tuple((1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[a-z]+", norm))
    n = _num(v)
    return n + (0,) * (3 - len(n)) + ("",)


def in_range(version: str, rg: dict, family: str = "fortios") -> bool:
    v = version_key(family, version)
    if rg.get("start"):
        s = version_key(family, rg["start"])
        if v < s or (v == s and rg.get("start_inclusive") is False):
            return False
    if rg.get("end"):
        e = version_key(family, rg["end"])
        if v > e or (v == e and not rg.get("end_inclusive", False)):
            return False
    return True


# --------------------------------------------------------------------------- prerequisite checks
def _cisco_block(raw: str, header: str) -> list[str]:
    out, inside = [], False
    for line in raw.splitlines():
        if re.match(header, line, re.I):
            inside = True
            continue
        if inside:
            if line[:1].isspace():
                out.append(line.strip())
            else:
                inside = False
    return out


def _fortios_section(raw: str, name: str) -> list[str] | None:
    m = re.search(rf"(?ims)^\s*config\s+{re.escape(name)}\s*$(.*?)^\s*end\s*$", raw)
    return [x.strip() for x in m.group(1).splitlines()] if m else None


def _check_fortios_sslvpn(raw: str):
    body = _fortios_section(raw, "vpn ssl settings")
    if body is None:
        return None
    if any(x.startswith("set status disable") for x in body):
        return False
    return True if any(x.startswith("set source-interface") for x in body) else None


PREREQUISITES = {
    "cisco.web_ui_enabled": ("HTTP or HTTPS server (web UI) enabled",
                             lambda raw: bool(re.search(r"(?im)^\s*ip\s+http\s+(?:secure-)?server\s*$", raw))),
    "cisco.snmp_enabled": ("SNMP configured", lambda raw: bool(re.search(r"(?im)^\s*snmp-server\s+(?:community|user|group|host)\b", raw))),
    "cisco.ikev2_configured": ("IKEv2 configured", lambda raw: bool(re.search(r"(?im)^\s*crypto\s+ikev2\s+(?:proposal|policy|profile|keyring)\b", raw))),
    "cisco.ikev1_configured": ("IKEv1 (ISAKMP) configured", lambda raw: bool(re.search(r"(?im)^\s*crypto\s+isakmp\s+(?:policy|key|profile)\b", raw))),
    "cisco.ssh_enabled": ("SSH server enabled", lambda raw: bool(re.search(r"(?im)^\s*ip\s+ssh\b", raw)) or
                          any(re.search(r"transport\s+input\s+.*\bssh\b", x) for x in _cisco_block(raw, r"^line\s+vty"))),
    "cisco.bgp_configured": ("BGP configured", lambda raw: bool(re.search(r"(?im)^\s*router\s+bgp\s+\d+", raw))),
    "cisco.ospf_configured": ("OSPF configured", lambda raw: bool(re.search(r"(?im)^\s*router\s+ospf\s+\d+", raw))),
    "fortios.sslvpn_enabled": ("SSL-VPN enabled", _check_fortios_sslvpn),
    "panos.globalprotect_enabled": ("GlobalProtect portal or gateway configured",
                                    lambda raw: bool(re.search(r"global-protect-(?:portal|gateway)\b", raw, re.I))),
    "junos.jweb_enabled": ("J-Web (web-management) enabled", lambda raw: bool(re.search(r"\bweb-management\b", raw, re.I))),
    "fortios.admin_https_on_interface": ("HTTPS administrative access on an interface",
                                         lambda raw: bool(re.search(r"(?im)^\s*set\s+allowaccess\s+.*\bhttps\b", raw))),
}


# The cisco.* checks above read IOS / IOS XE syntax. ASA and NX-OS express the same features differently.
FAMILY_PREREQUISITES = {
    "asa": {
        "cisco.web_ui_enabled": ("ASDM or WebVPN web server enabled",
                                 lambda raw: bool(re.search(r"(?im)^\s*http\s+server\s+enable\b", raw)) or
                                 any(re.match(r"enable\s+\S+", x) for x in _cisco_block(raw, r"^webvpn\s*$"))),
        "cisco.ikev1_configured": ("IKEv1 enabled", lambda raw: bool(re.search(r"(?im)^\s*crypto\s+ikev1\s+(?:enable|policy)\b", raw))),
        "cisco.ikev2_configured": ("IKEv2 enabled", lambda raw: bool(re.search(r"(?im)^\s*crypto\s+ikev2\s+(?:enable|policy)\b", raw))),
        "cisco.ssh_enabled": ("SSH management enabled", lambda raw: bool(re.search(r"(?im)^\s*ssh\s+\S+\s+\S+\s+\S+\s*$", raw))),
        "cisco.ospf_configured": ("OSPF configured", lambda raw: bool(re.search(r"(?im)^\s*router\s+ospf\s+\d+", raw))),
    },
    "nx-os": {
        "cisco.web_ui_enabled": ("NX-API enabled", lambda raw: bool(re.search(r"(?im)^\s*feature\s+nxapi\b", raw))),
        "cisco.ssh_enabled": ("SSH enabled", lambda raw: not re.search(r"(?im)^\s*no\s+feature\s+ssh\b", raw)),
        "cisco.ospf_configured": ("OSPF configured", lambda raw: bool(re.search(r"(?im)^\s*router\s+ospf\s+\S+", raw))),
        "cisco.ikev1_configured": None, "cisco.ikev2_configured": None,
    },
}
# Which prerequisite namespaces a family's configuration can be evaluated against.
FAMILY_NAMESPACES = {"ios": ("cisco.",), "ios-xe": ("cisco.",), "asa": ("cisco.",), "nx-os": ("cisco.",),
                     "fortios": ("fortios.",), "pan-os": ("panos.",), "junos": ("junos.",), "eos": ()}


def evaluate_prerequisites(ids: list[str], raw: str, family: str | None = None) -> list[dict]:
    out = []
    if family:
        ids = [p for p in ids if p.startswith(FAMILY_NAMESPACES.get(family, ()))] if FAMILY_NAMESPACES.get(family) else []
    for pid in ids:
        override = FAMILY_PREREQUISITES.get(family or "", {})
        if pid in override:
            if override[pid] is None:
                continue
            label, fn = override[pid]
            try:
                value = fn(raw)
            except Exception:  # noqa: BLE001
                value = None
            out.append({"id": pid, "label": label, "result": value})
            continue
        if pid not in PREREQUISITES:
            out.append({"id": pid, "label": pid, "result": None, "note": "Check not known to this NetAudit version."})
            continue
        label, fn = PREREQUISITES[pid]
        try:
            value = fn(raw)
        except Exception:  # noqa: BLE001
            value = None
        out.append({"id": pid, "label": label, "result": value})
    return out


# --------------------------------------------------------------------------- matching
STATUS_LABELS = {"affected": "Affected", "potentially_affected": "Version affected, feature use not verified",
                 "manual_review": "Manual review", "not_affected": "Not affected"}


def match_device(vendor: str, facts: dict, raw: str, records: list[dict], bundle: dict) -> tuple[list[dict], str]:
    """Return (matches, note). `records` must be the bundle records for the device's OS family."""
    family, version, note = device_os(vendor, facts)
    if not family:
        return [], ""
    train = _train_only(family, facts) if not version else None
    if not version and not train:
        return [], note or "Exact software version not identified; vulnerability matching skipped."
    out = []
    for r in records:
        hit, how = None, "exact"
        for a in r["affected"]:
            if a["os_family"] != family:
                continue
            listed = {normalise(family, v) for v in a["versions"]}
            if train:
                # Only the release train is known (IOS XE '17.3'): report what affects at least one build of that train.
                if any(v and (v == train or v.startswith(train + ".")) for v in listed) or any(_range_overlaps_train(rg, train, family) for rg in a["ranges"]):
                    hit, how = f"at least one {train} build is listed as affected; the exact build decides", "train"
                continue
            if version in listed:
                hit, how = f"version {version} is listed as affected", "exact"
                break
            if family == "ios":
                continue
            if family in ("nx-os", "asa"):            # NVD sometimes lists a whole train ('7.3', '9.16') as the version
                mm = re.match(r"(\d+\.\d+)", version)
                if mm and mm.group(1) in listed:
                    hit, how = f"NVD lists the whole {mm.group(1)} train as affected (confirm in Cisco's Software Checker)", "train"
            for rg in a["ranges"]:
                if in_range(version, rg, family):
                    hit, how = f"version {version} is inside the affected range " + _range_text(rg), "range"
                    if family in EXACT_FAMILIES:
                        hit += " (NVD range; confirm the release train in Cisco's Software Checker)"
        if not hit:
            continue
        fixed = [normalise(family, v) for v in r.get("fixed", {}).get(family, [])]
        if version in fixed:
            continue
        prereq = evaluate_prerequisites(r["prerequisites"], raw, family)
        if any(p["result"] is False for p in prereq):
            status, reason = "not_affected", "A required feature is not configured: " + ", ".join(p["label"] for p in prereq if p["result"] is False)
        elif prereq and all(p["result"] is True for p in prereq):
            status, reason = "affected", hit + "; all listed prerequisites are configured"
        elif prereq:
            status, reason = "manual_review", hit + "; some prerequisites could not be evaluated"
        else:
            status, reason = "potentially_affected", hit + "; the advisory's feature prerequisites were not evaluated"
        if status == "affected" and (how == "train" or (how == "range" and family in EXACT_FAMILIES)):
            status = "potentially_affected"
        match_id = "VM-" + hashlib.sha256(f"{r['id']}|{family}|{version or train}".encode()).hexdigest()[:10].upper()
        epss, pct = r.get("epss"), r.get("epss_percentile")
        xclass, xreason = (exploit_class(r["kev"], epss, r["cvss_score"], r.get("vulncheck_kev", False), r.get("exploits", []))
                           if status != "not_affected" else ("", ""))
        out.append({"match_id": match_id, "vuln_id": r["id"], "title": r["title"], "summary": r["summary"], "source": r["source"],
                    "cves": r["cves"] or ([r["id"]] if r["id"].startswith("CVE-") else []), "advisory_ids": r["advisory_ids"],
                    "cvss_score": r["cvss_score"], "cvss_vector": r["cvss_vector"], "severity": _sev(r), "kev": r["kev"],
                    "kev_added": r["kev_added"], "published": r["published"], "references": r["references"],
                    "epss": epss, "epss_percentile": pct, "exploit_class": xclass, "exploit_class_reason": xreason,
                    "vulncheck_kev": r.get("vulncheck_kev", False), "exploits": r.get("exploits", []),
                    "os_family": family, "version": version or f"{train} (train)", "match": how, "status": status, "status_label": STATUS_LABELS[status],
                    "reason": reason, "prerequisites": prereq, "fixed_versions": r.get("fixed", {}).get(family, []),
                    "bundle_id": bundle.get("bundle_id", ""), "bundle_version": bundle.get("bundle_version", ""),
                    "workflow_status": "Open", "analyst_note": ""})
    out = [m for m in out if m["status"] != "not_affected"] + [m for m in out if m["status"] == "not_affected"]
    rank = {c: i for i, c in enumerate(EXPLOIT_CLASSES)}
    out.sort(key=lambda m: (m["status"] == "not_affected", rank.get(m["exploit_class"], 9), not m["kev"], -(m["epss"] or 0),
                            -(m["cvss_score"] or 0), m["vuln_id"]))
    return out, (note + " Matches cover every build of the train; give the exact build to narrow them.") if train else ""


def _train_only(family: str, facts: dict) -> str | None:
    """'17.3' when an IOS XE configuration names only the release train."""
    if family != "ios-xe":
        return None
    v = normalise("ios-xe", (facts or {}).get("os_build") or (facts or {}).get("os_version") or "")
    return v if v and v.count(".") == 1 and re.fullmatch(r"\d+\.\d+", v) else None


def _range_overlaps_train(rg: dict, train: str, family: str) -> bool:
    lo, hi = version_key(family, train + ".0"), version_key(family, train + ".99z")
    if rg.get("start") and version_key(family, rg["start"]) > hi:
        return False
    if rg.get("end"):
        e = version_key(family, rg["end"])
        if e < lo or (e == lo and not rg.get("end_inclusive")):
            return False
    return bool(rg.get("start") or rg.get("end"))


def _range_text(rg: dict) -> str:
    lo = f"{'from' if rg.get('start_inclusive', True) else 'after'} {rg['start']}" if rg.get("start") else "up to"
    hi = f"{'through' if rg.get('end_inclusive') else 'before'} {rg['end']}" if rg.get("end") else "and later"
    return f"({lo} {hi})".replace("up to before", "before").replace("up to through", "through")


def _sev(r: dict) -> str:
    if r.get("severity"):
        return r["severity"].capitalize()
    s = r.get("cvss_score")
    if s is None:
        return "Unknown"
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low" if s > 0 else "None"
