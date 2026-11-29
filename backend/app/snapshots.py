"""Encrypted, redacted configuration snapshots (2.0).

The uploaded file is passed line by line through the redactor (line numbers are preserved), compressed and
encrypted with AES-256-GCM. Unredacted text is never written anywhere. The data key comes from
NETAUDIT_DATA_KEY (base64, 32 bytes) or a key file created on first use next to the database
(`netaudit.key`, owner-only permissions). Back up the key separately: without it snapshots cannot be read.
"""
from __future__ import annotations

import base64
import gzip
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .redaction import redact_config


def _key_path() -> Path:
    db_path = Path(os.getenv("NETAUDIT_DB_PATH", str(Path(__file__).resolve().parents[1] / "data" / "netaudit.db")))
    return Path(os.getenv("NETAUDIT_KEY_FILE", str(db_path.parent / "netaudit.key")))


def data_key() -> bytes:
    env = os.getenv("NETAUDIT_DATA_KEY")
    if env:
        key = base64.b64decode(env)
        if len(key) != 32:
            raise RuntimeError("NETAUDIT_DATA_KEY must be 32 bytes, base64-encoded.")
        return key
    path = _key_path()
    if path.exists():
        return base64.b64decode(path.read_text().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(base64.b64encode(key).decode())
    return key


def key_location() -> str:
    return "NETAUDIT_DATA_KEY environment variable" if os.getenv("NETAUDIT_DATA_KEY") else str(_key_path())


def _dir() -> Path:
    base = Path(os.getenv("NETAUDIT_EVIDENCE_DIR", str(Path(__file__).resolve().parents[1] / "data" / "evidence")))
    return base.parent / "snapshots"


def _path(audit_id: str, index: int) -> Path:
    safe = "".join(ch for ch in audit_id if ch.isalnum() or ch == "-")
    return _dir() / safe / f"{index}.bin"


def store(audit_id: str, index: int, text: str) -> None:
    lines = redact_config(text)
    plain = gzip.compress("\n".join(lines).encode("utf-8"))
    nonce = os.urandom(12)
    blob = nonce + AESGCM(data_key()).encrypt(nonce, plain, f"{audit_id}|{index}".encode())
    path = _path(audit_id, index)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)


def load(audit_id: str, index: int) -> list[str] | None:
    path = _path(audit_id, index)
    if not path.is_file():
        return None
    blob = path.read_bytes()
    plain = AESGCM(data_key()).decrypt(blob[:12], blob[12:], f"{audit_id}|{index}".encode())
    lines = gzip.decompress(plain).decode("utf-8").split("\n")
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()                     # a final newline ends the last line; it does not start another
    return lines


def exists(audit_id: str, index: int) -> bool:
    return _path(audit_id, index).is_file()


def directory() -> Path:
    return _dir()
