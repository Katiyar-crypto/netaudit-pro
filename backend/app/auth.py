"""Local authentication helpers for NetAudit Pro (stdlib only).

Security properties (v1.6.0):
- PBKDF2-HMAC-SHA256 password hashing (310,000 iterations).
- HMAC-SHA256 signed bearer tokens. Tokens are never accepted unless a token
  secret of at least 32 characters is configured; the API refuses to start with
  authentication enabled and a missing/short secret.
- Tokens carry the user's token version, so a password change or an
  administrator-forced sign-out invalidates every outstanding session.
- In-process login throttling with temporary lockout per username and per
  client address.
- Constant-work verification for unknown usernames (no timing oracle).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from fastapi import HTTPException, Request

ROLES = {"Admin", "Auditor", "Reviewer", "Viewer"}
PBKDF2_ITERATIONS = 310_000
MIN_SECRET_LENGTH = 32
MIN_PASSWORD_LENGTH = 12


def token_ttl() -> int:
    return int(os.getenv("NETAUDIT_TOKEN_TTL", "28800"))


def auth_enabled() -> bool:
    return os.getenv("NETAUDIT_AUTH_ENABLED", "false").strip().lower() in {"1", "true", "yes"}


def _secret() -> str:
    return os.getenv("NETAUDIT_TOKEN_SECRET", "")


def secret_is_valid() -> bool:
    return len(_secret()) >= MIN_SECRET_LENGTH


def validate_auth_configuration() -> None:
    """Fail closed: never run an authenticated deployment with a weak signing key."""
    if auth_enabled() and not secret_is_valid():
        raise RuntimeError(
            "NETAUDIT_AUTH_ENABLED is true but NETAUDIT_TOKEN_SECRET is missing or shorter than "
            f"{MIN_SECRET_LENGTH} characters. Refusing to start: tokens could otherwise be forged."
        )


# --------------------------------------------------------------------------- passwords
def hash_password(password, salt=None):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return base64.urlsafe_b64encode(salt).decode(), base64.urlsafe_b64encode(digest).decode()


def verify_password(password, salt_text, digest_text):
    try:
        salt = base64.urlsafe_b64decode(salt_text.encode())
        expected = base64.urlsafe_b64decode(digest_text.encode())
        actual = hashlib.pbkdf2_hmac("sha256", str(password).encode(), salt, PBKDF2_ITERATIONS)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


_DUMMY_SALT, _DUMMY_HASH = base64.urlsafe_b64encode(b"\x00" * 16).decode(), base64.urlsafe_b64encode(b"\x00" * 32).decode()


def burn_password_check(password) -> None:
    """Spend the same PBKDF2 work for unknown users to avoid username enumeration by timing."""
    verify_password(password, _DUMMY_SALT, _DUMMY_HASH)


# --------------------------------------------------------------------------- tokens
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def issue_token(user: dict) -> str:
    if not secret_is_valid():
        raise RuntimeError("NETAUDIT_TOKEN_SECRET must contain at least 32 characters when authentication is enabled.")
    now = int(time.time())
    payload = {"sub": user["username"], "role": user["role"], "tv": int(user.get("token_version", 0)),
               "iat": now, "exp": now + token_ttl()}
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64(hmac.new(_secret().encode(), body.encode(), hashlib.sha256).digest())
    return body + "." + sig


def read_token(token: str):
    if not secret_is_valid() or not token:
        return None
    try:
        body, signature = token.split(".", 1)
        expected = _b64(hmac.new(_secret().encode(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if not isinstance(payload, dict) or payload.get("exp", 0) < time.time() or payload.get("role") not in ROLES:
            return None
        return payload
    except Exception:
        return None


# --------------------------------------------------------------------------- login throttling
class LoginThrottle:
    """Sliding-window failure counter with temporary lockout.

    State is kept in SQLite when a store is attached (``attach_store``), so lockouts
    survive API restarts and are shared by every worker process on the host.
    """

    def __init__(self, max_failures: int = 5, window_seconds: int = 900, lockout_seconds: int = 900):
        self.max_failures = max_failures
        self.window = window_seconds
        self.lockout = lockout_seconds
        self._memory: dict[str, tuple[list[float], float]] = {}
        self._store = None
        self._lock = threading.Lock()

    def attach_store(self, store) -> None:
        self._store = store

    def _get(self, key):
        if self._store is not None:
            return self._store.throttle_get(key)
        return self._memory.get(key, ([], 0.0))

    def _put(self, key, failures, locked_until):
        if self._store is not None:
            self._store.throttle_put(key, failures, locked_until)
        else:
            self._memory[key] = (failures, locked_until)

    def _keys(self, username: str, client: str) -> list[str]:
        return [f"user:{username.lower()}", f"ip:{client}"]

    def retry_after(self, username: str, client: str) -> int:
        now = time.time()
        with self._lock:
            waits = [int(self._get(k)[1] - now) for k in self._keys(username, client)]
        wait = max(waits + [0])
        return wait if wait > 0 else 0

    def failure(self, username: str, client: str) -> None:
        now = time.time()
        with self._lock:
            for key in self._keys(username, client):
                failures, locked_until = self._get(key)
                failures = [t for t in failures if now - t < self.window] + [now]
                limit = self.max_failures if key.startswith("user:") else self.max_failures * 4
                if len(failures) >= limit:
                    locked_until, failures = now + self.lockout, []
                self._put(key, failures, locked_until)

    def success(self, username: str, client: str) -> None:
        with self._lock:
            key = f"user:{username.lower()}"
            self._put(key, [], self._get(key)[1])

    def reset(self) -> None:
        with self._lock:
            self._memory.clear()
            if self._store is not None:
                self._store.throttle_clear()


LOGIN_THROTTLE = LoginThrottle(
    max_failures=int(os.getenv("NETAUDIT_LOGIN_MAX_FAILURES", "5")),
    lockout_seconds=int(os.getenv("NETAUDIT_LOGIN_LOCKOUT_SECONDS", "900")),
)


# --------------------------------------------------------------------------- request identity
LOCAL_USER = {"sub": "local-mode", "username": "local-mode", "role": "Admin"}


def actor_name(user: dict) -> str:
    return str(user.get("sub") or user.get("username") or "unknown")


def current_user(request: Request) -> dict:
    """Identity resolved by the authentication middleware for this request."""
    if not auth_enabled():
        return dict(LOCAL_USER)
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(401, "Authentication required.")
    return user


def require_roles(*roles: str):
    allowed = set(roles)
    unknown = allowed - ROLES
    if unknown:
        raise ValueError(f"Unknown roles: {unknown}")

    def dependency(request: Request) -> dict:
        user = current_user(request)
        if user["role"] not in allowed:
            raise HTTPException(403, "Your role is not permitted to perform this action.")
        return user

    dependency.__netaudit_roles__ = frozenset(allowed)  # introspected by the RBAC route test
    return dependency


# Convenience dependencies used by route declarations.
ANY_ROLE = require_roles("Admin", "Auditor", "Reviewer", "Viewer")
ADMIN = require_roles("Admin")
AUDIT_WRITERS = require_roles("Admin", "Auditor")
WORKFLOW_WRITERS = require_roles("Admin", "Auditor", "Reviewer")
ACTIVITY_READERS = require_roles("Admin", "Reviewer")
REVIEWERS = require_roles("Admin", "Reviewer")
