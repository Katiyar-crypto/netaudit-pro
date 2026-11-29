"""TOTP (RFC 6238) two-factor sign-in with single-use recovery codes.

Secrets are encrypted at rest with AES-256-GCM using a key derived from NETAUDIT_TOKEN_SECRET; recovery codes
are stored only as SHA-256 hashes. A code can be used once (the last accepted time step is remembered).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
import urllib.parse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STEP = 30
DIGITS = 6
WINDOW = 1      # accept one step of clock drift either side


def _key() -> bytes:
    return hashlib.sha256(("netaudit-mfa|" + os.getenv("NETAUDIT_TOKEN_SECRET", "")).encode()).digest()


def encrypt_secret(secret: str) -> str:
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(_key()).encrypt(nonce, secret.encode(), b"totp")).decode()


def decrypt_secret(blob: str) -> str:
    raw = base64.b64decode(blob)
    return AESGCM(_key()).decrypt(raw[:12], raw[12:], b"totp").decode()


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** DIGITS)
    return str(code).zfill(DIGITS)


def verify(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """Return the matched time step (to store as last_step), or None."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != DIGITS:
        return None
    current = int((now if now is not None else time.time()) // STEP)
    for step in range(current - WINDOW, current + WINDOW + 1):
        if step > last_step and hmac.compare_digest(totp(secret, step), code):
            return step
    return None


def provisioning_uri(secret: str, username: str, issuer: str = "NetAudit Pro") -> str:
    label = urllib.parse.quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def qr_svg(uri: str) -> str:
    import segno
    import io
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=2, dark="#18212c", light="#ffffff")
    return buf.getvalue().decode()


def new_recovery_codes(n: int = 8) -> tuple[list[str], str]:
    codes = ["-".join(secrets.token_hex(3) for _ in range(2)) for _ in range(n)]
    return codes, json.dumps([hashlib.sha256(c.encode()).hexdigest() for c in codes])


def use_recovery_code(stored_json: str, code: str) -> str | None:
    """Return the updated JSON with the code removed, or None if the code is not valid."""
    hashes = json.loads(stored_json or "[]")
    digest = hashlib.sha256(code.strip().lower().encode()).hexdigest()
    if digest not in hashes:
        return None
    hashes.remove(digest)
    return json.dumps(hashes)
