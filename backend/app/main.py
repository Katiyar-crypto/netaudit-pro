"""NetAudit Pro API.

Authorization model (v1.6.0): the middleware only *authenticates* (token
signature, expiry, account state, token version). Every route declares its own
role requirement with a FastAPI dependency; there is no path-string matching.
``tests/test_api_security.py`` enforces that every /api route carries a role
dependency.
"""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

from . import __version__
from .auth import (ACTIVITY_READERS, ADMIN, ANY_ROLE, AUDIT_WRITERS, LOGIN_THROTTLE, ROLES, WORKFLOW_WRITERS,
                   actor_name, auth_enabled, burn_password_check, hash_password, issue_token, read_token,
                   validate_auth_configuration, verify_password)
from .benchmarks import available_profiles, evaluate_audit
from .compliance import attach_compliance_refs, compliance_counts, score_findings
from .coverage import CATALOGS, UNSUPPORTED_CATALOG, assess_device_coverage, summarize_coverage
from .database import db
from .findings import (VERIFICATION_STATUSES, WORKFLOW_STATUSES, assign_finding_ids, ensure_ids, rescore,
                       unique_filenames)
from .models import AuditResult, DeviceSummary
from .parser import parse_config
from .profiles import BUILTIN_RULES, apply_profile, seed_profiles, validate_profile
from .assessment import EXPOSURE, ENGINE_VERSION, asset_key, fingerprint, locate_evidence, mask_reused_secrets, outcome_summary, rule_outcomes, run_rules
from .remediation import advice as remediation_advice
from . import audit_service, mfa
from .config_doc import document as document_config
from . import stig_checks as builtin_stig
from .redaction import redact_config
from .rules import audit_config

validate_auth_configuration()  # fail closed before serving a single request
LOGIN_THROTTLE.attach_store(db)

app = FastAPI(title="NetAudit Pro API", version=__version__,
              description="Offline network configuration assessment for Cisco IOS/IOS XE and FortiGate with explicit control coverage reporting.")
app.add_middleware(CORSMiddleware,
                   allow_origins=[o.strip() for o in os.getenv("NETAUDIT_CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()],
                   allow_credentials=False, allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                   allow_headers=["Authorization", "Content-Type"])

seed_profiles()

if os.getenv("NETAUDIT_ADMIN_USERNAME") and os.getenv("NETAUDIT_ADMIN_PASSWORD"):
    _admin = os.environ["NETAUDIT_ADMIN_USERNAME"].strip()
    if not db.get_user(_admin):
        try:
            _salt, _digest = hash_password(os.environ["NETAUDIT_ADMIN_PASSWORD"])
        except ValueError as exc:
            raise RuntimeError("NETAUDIT_ADMIN_PASSWORD must be at least 12 characters.") from exc
        db.create_user(_admin, _admin, "Admin", _salt, _digest)

PUBLIC_PATHS = {"/api/health", "/api/auth/status", "/api/auth/login"}
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
CONFIG_EXTENSIONS = {".cfg", ".txt", ".conf", ".backup", ".bak", ".xml", ".set", ".log"}
ALLOWED = CONFIG_EXTENSIONS  # backwards-compatible name
MAX_FILE_BYTES = int(os.getenv("NETAUDIT_MAX_FILE_BYTES", str(5 * 1024 * 1024)))
MAX_FILES = int(os.getenv("NETAUDIT_MAX_FILES", "30"))
MAX_REQUEST_BYTES = int(os.getenv("NETAUDIT_MAX_REQUEST_BYTES", str(100 * 1024 * 1024)))
EVIDENCE_MAX_BYTES = 10 * 1024 * 1024
EVIDENCE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                  ".pdf": "application/pdf", ".txt": "text/plain", ".log": "text/plain"}
SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                    "X-Frame-Options": "DENY", "Cache-Control": "no-store"}


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Pure ASGI guard that counts request-body bytes as they stream in.

    Unlike a Content-Length check, this also stops chunked uploads that never
    declare a length, before multipart parsing buffers them.
    """

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return
        received = 0
        started = False
        exceeded = False
        body = b'{"detail":"Request body exceeds the configured size limit."}'

        async def limited_receive():
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _BodyTooLarge()
            return message

        async def tracking_send(message):
            nonlocal started
            if exceeded:
                # The framework may convert the aborted body read into a generic 4xx; replace it with 413.
                if message["type"] == "http.response.start":
                    started = True
                    await send({"type": "http.response.start", "status": 413,
                                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                            (b"x-content-type-options", b"nosniff")]})
                elif message["type"] == "http.response.body" and not message.get("more_body", False):
                    await send({"type": "http.response.body", "body": body})
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except Exception as exc:  # anyio may wrap the error in an ExceptionGroup
            if not _contains_too_large(exc):
                raise
            if not started:
                await send({"type": "http.response.start", "status": 413,
                            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                        (b"x-content-type-options", b"nosniff")]})
                await send({"type": "http.response.body", "body": body})


def _contains_too_large(exc: BaseException) -> bool:
    if isinstance(exc, _BodyTooLarge):
        return True
    for inner in getattr(exc, "exceptions", ()) or ():
        if _contains_too_large(inner):
            return True
    return isinstance(exc.__cause__, _BodyTooLarge) or isinstance(exc.__context__, _BodyTooLarge)


def _json_error(status: int, detail: str, headers: dict | None = None) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status, headers={**SECURITY_HEADERS, **(headers or {})})


@app.middleware("http")
async def authenticate_and_record(request: Request, call_next):
    path = request.url.path
    method = request.method.upper()
    if path.startswith("/api/"):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_REQUEST_BYTES:
            return _json_error(413, f"Request exceeds the {MAX_REQUEST_BYTES // (1024 * 1024)} MB limit.")
    if method == "OPTIONS" or not path.startswith("/api/") or path in PUBLIC_PATHS:
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    if auth_enabled():
        header = request.headers.get("authorization", "")
        token = read_token(header[7:]) if header.startswith("Bearer ") else None
        if not token:
            return _json_error(401, "Authentication required or session expired.")
        stored = db.get_user(token["sub"])
        if (not stored or not stored["active"] or stored["role"] != token["role"]
                or int(stored.get("token_version") or 0) != int(token.get("tv", 0))):
            return _json_error(401, "Session is no longer valid. Sign in again.")
        request.state.user = {**token, "username": stored["username"], "display_name": stored["display_name"]}
    else:
        request.state.user = {"sub": "local-mode", "username": "local-mode", "role": "Admin"}

    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if method not in READ_ONLY_METHODS and response.status_code < 400:
        try:
            db.log_activity(actor_name(request.state.user), method, path)
        except Exception:
            pass
    return response


app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)


# =================================================================== authentication
@app.get("/api/health")
def health():
    return {"status": "ok", "service": "NetAudit Pro API", "version": __version__}


@app.get("/api/auth/status")
def authentication_status():
    return {"enabled": auth_enabled(), "setup_required": auth_enabled() and len(db.list_users()) == 0,
            "roles": sorted(ROLES)}


@app.post("/api/auth/login")
def login(request: Request, payload: dict = Body(...)):
    if not auth_enabled():
        raise HTTPException(400, "Authentication is disabled. Set NETAUDIT_AUTH_ENABLED=true to enable it.")
    username = str(payload.get("username", "")).strip()[:80]
    password = str(payload.get("password", ""))[:1024]
    client = request.client.host if request.client else "unknown"
    wait = LOGIN_THROTTLE.retry_after(username, client)
    if wait:
        raise HTTPException(429, f"Too many failed sign-in attempts. Try again in {wait} seconds.",
                            headers={"Retry-After": str(wait)})
    user = db.get_user(username) if username else None
    if user is None:
        burn_password_check(password)
    if not user or not user["active"] or not verify_password(password, user["salt"], user["password_hash"]):
        LOGIN_THROTTLE.failure(username, client)
        db.log_activity(username or "(blank)", "LOGIN_FAILED", "session", f"client={client}")
        raise HTTPException(401, "Invalid username or password.")
    state = db.mfa_state(username)
    if state.get("mfa_enabled"):
        code = str(payload.get("otp", "")).strip()[:32]
        if not code:
            raise HTTPException(401, "mfa_required")
        step = mfa.verify(mfa.decrypt_secret(state["mfa_secret"]), code, int(state.get("mfa_last_step") or 0))
        if step is not None:
            db.set_mfa(username, mfa_last_step=step)
        else:
            remaining = mfa.use_recovery_code(state.get("recovery_codes_json", "[]"), code)
            if remaining is None:
                LOGIN_THROTTLE.failure(username, client)
                db.log_activity(username, "LOGIN_FAILED", "session", f"client={client}; invalid second factor")
                raise HTTPException(401, "The authentication code is not valid.")
            db.set_mfa(username, recovery_codes_json=remaining)
            db.log_activity(username, "MFA_RECOVERY_CODE_USED", "session", f"client={client}")
    LOGIN_THROTTLE.success(username, client)
    public = {"username": user["username"], "display_name": user["display_name"], "role": user["role"],
              "token_version": user.get("token_version", 0)}
    db.log_activity(username, "LOGIN", "session", f"client={client}")
    token = issue_token(public)
    public.pop("token_version")
    return {"access_token": token, "token_type": "bearer", "user": public}


@app.get("/api/auth/me")
def who_am_i(user=Depends(ANY_ROLE)):
    if user["sub"] == "local-mode":
        return {"username": "local-mode", "display_name": "Local operator", "role": "Admin"}
    stored = db.get_user(user["sub"])
    return {"username": stored["username"], "display_name": stored["display_name"], "role": stored["role"]}


@app.post("/api/auth/change-password")
def change_own_password(payload: dict = Body(...), user=Depends(ANY_ROLE)):
    if user["sub"] == "local-mode":
        raise HTTPException(400, "Password management requires authentication to be enabled.")
    stored = db.get_user(user["sub"])
    if not stored or not verify_password(str(payload.get("current_password", "")), stored["salt"], stored["password_hash"]):
        raise HTTPException(403, "Current password is incorrect.")
    new_password = str(payload.get("new_password", ""))
    if verify_password(new_password, stored["salt"], stored["password_hash"]):
        raise HTTPException(422, "The new password must differ from the current password.")
    try:
        salt, digest = hash_password(new_password)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.set_password(stored["username"], salt, digest)
    db.log_activity(stored["username"], "CHANGE_PASSWORD", stored["username"])
    return {"status": "updated", "detail": "Password changed. All sessions were signed out; sign in again."}


# =================================================================== users and activity
@app.post("/api/users")
def create_user(payload: dict = Body(...), actor=Depends(ADMIN)):
    username = str(payload.get("username", "")).strip()
    display_name = str(payload.get("display_name", username)).strip()[:120]
    role = payload.get("role")
    if not username or len(username) > 80 or role not in ROLES:
        raise HTTPException(422, "Provide a username (max 80 characters) and a valid role.")
    try:
        salt, digest = hash_password(str(payload.get("password", "")))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    organizations = _validated_organizations(payload.get("organizations"))
    created = db.create_user(username, display_name, role, salt, digest, organizations)
    if not created:
        raise HTTPException(409, "Username already exists.")
    db.log_activity(actor_name(actor), "CREATE_USER", username, f"role={role}")
    return {"username": created["username"], "display_name": created["display_name"], "role": created["role"]}


def _validated_organizations(value) -> list[str] | None:
    if value is None:
        return None
    known = {o["organization_id"] for o in db.list_organizations()}
    if not isinstance(value, list) or any(o not in known for o in value):
        raise HTTPException(422, "organizations must be a list of existing organization IDs.")
    return list(dict.fromkeys(value))


@app.get("/api/users")
def get_users(actor=Depends(ADMIN)):
    users = db.list_users()
    for u in users:
        u["organizations"] = sorted(db.user_organizations(u["username"]))
        u["mfa_enabled"] = bool(db.mfa_state(u["username"]).get("mfa_enabled"))
    return {"users": users}


@app.patch("/api/users/{username}")
def change_user(username: str, payload: dict = Body(...), actor=Depends(ADMIN)):
    if set(payload) - {"role", "active", "display_name", "organizations"}:
        raise HTTPException(400, "Allowed fields: role, active, display_name, organizations.")
    if "role" in payload and payload["role"] not in ROLES:
        raise HTTPException(422, "Invalid role.")
    if username == actor_name(actor) and (payload.get("active") is False or payload.get("role", "Admin") != "Admin"):
        raise HTTPException(422, "You cannot deactivate or demote your own account.")
    organizations = _validated_organizations(payload.get("organizations"))
    user = db.update_user(username, payload.get("role"), payload.get("active"), payload.get("display_name"))
    if not user:
        raise HTTPException(404, "User not found.")
    if organizations is not None:
        db.set_memberships(username, organizations)
        db.revoke_sessions(username)
    db.log_activity(actor_name(actor), "UPDATE_USER", username)
    return {"username": user["username"], "role": user["role"], "active": bool(user["active"])}


@app.post("/api/users/{username}/reset-password")
def reset_user_password(username: str, payload: dict = Body(...), actor=Depends(ADMIN)):
    if not db.get_user(username):
        raise HTTPException(404, "User not found.")
    try:
        salt, digest = hash_password(str(payload.get("new_password", "")))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.set_password(username, salt, digest)
    db.log_activity(actor_name(actor), "RESET_PASSWORD", username)
    return {"status": "updated", "username": username}


@app.post("/api/users/{username}/revoke-sessions")
def revoke_user_sessions(username: str, actor=Depends(ADMIN)):
    if not db.revoke_sessions(username):
        raise HTTPException(404, "User not found.")
    db.log_activity(actor_name(actor), "REVOKE_SESSIONS", username)
    return {"status": "revoked", "username": username}


@app.get("/api/activity")
def activity_log(limit: int = 100, actor=Depends(ACTIVITY_READERS)):
    if actor.get("role") != "Admin":
        return {"events": db.scoped_activity(org_scope(actor), max(1, min(int(limit), 500)))}
    return {"events": db.list_activity(limit)}


# =================================================================== organizations / projects
@app.get("/api/organizations")
def list_organizations(user=Depends(ANY_ROLE)):
    scope = org_scope(user)
    return {"organizations": [o for o in db.list_organizations() if scope is None or o["organization_id"] in scope]}


@app.post("/api/organizations")
def create_organization(payload: dict = Body(...), actor=Depends(ADMIN)):
    name = str(payload.get("name", "")).strip()
    if not name or len(name) > 120:
        raise HTTPException(422, "Organization name is required (maximum 120 characters).")
    organization = db.create_organization(name)
    if not organization:
        raise HTTPException(409, "An organization with this name already exists.")
    db.log_activity(actor_name(actor), "CREATE_ORGANIZATION", organization["organization_id"])
    return organization


@app.get("/api/projects")
def list_projects(organization_id: str | None = None, user=Depends(ANY_ROLE)):
    scope = org_scope(user)
    return {"projects": [p for p in db.list_projects(organization_id) if scope is None or p["organization_id"] in scope]}


@app.post("/api/projects")
def create_project(payload: dict = Body(...), actor=Depends(AUDIT_WRITERS)):
    organization_id = str(payload.get("organization_id", "")).strip()
    name = str(payload.get("name", "")).strip()
    description = str(payload.get("description", "")).strip()
    if not organization_id or not name or len(name) > 120 or len(description) > 500:
        raise HTTPException(422, "Provide organization_id, a project name (max 120) and description (max 500).")
    scope = org_scope(actor)
    if scope is not None and organization_id not in scope:
        raise HTTPException(404, "Organization not found or project name already exists in that organization.")
    project = db.create_project(organization_id, name, description)
    if not project:
        raise HTTPException(404, "Organization not found or project name already exists in that organization.")
    db.log_activity(actor_name(actor), "CREATE_PROJECT", project["project_id"], organization_id=organization_id)
    return project


@app.get("/api/executive/summary")
def executive_summary(project_id: str | None = None, user=Depends(ANY_ROLE)):
    if project_id:
        require_project(user, project_id)
    scope = org_scope(user)
    summary = db.executive_summary(project_id, None if scope is None else db.projects_in(scope))
    if summary is None:
        raise HTTPException(404, "Project not found.")
    return summary


# =================================================================== audits
def _utf16(raw: bytes) -> str | None:
    """Windows tools (PowerShell '>', Notepad 'Unicode') save text as UTF-16; decode it rather than refuse it."""
    head = raw[:4096]
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        enc = "utf-16"
    elif len(head) >= 64 and head[1::2].count(0) > 0.9 * len(head[1::2]):
        enc = "utf-16-le"
    elif len(head) >= 64 and head[0::2].count(0) > 0.9 * len(head[0::2]):
        enc = "utf-16-be"
    else:
        return None
    try:
        text = raw.decode(enc)
    except UnicodeDecodeError:
        return None
    return text.lstrip("\ufeff") if "\x00" not in text else None


def _decode_config(raw: bytes, filename: str) -> str:
    text16 = _utf16(raw)
    if text16 is not None:
        return text16
    if b"\x00" in raw[:65536]:
        raise HTTPException(415, f"{filename} is not a plain-text configuration backup.")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


async def _read_config_upload(upload: UploadFile) -> tuple[str, str]:
    filename = Path(upload.filename or "configuration.txt").name or "configuration.txt"
    ext = os.path.splitext(filename)[1].lower()
    if ext not in CONFIG_EXTENSIONS:
        raise HTTPException(415, f"Unsupported file extension for {filename}. Allowed: {', '.join(sorted(CONFIG_EXTENSIONS))}")
    raw = await upload.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise HTTPException(413, f"{filename} exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MB per-file limit.")
    if not raw.strip():
        raise HTTPException(400, f"{filename} is empty.")
    return filename, _decode_config(raw, filename)


def _document(parsed) -> dict:
    try:
        return document_config(parsed)
    except Exception:  # noqa: BLE001 - documentation is informative; it never blocks or alters the assessment
        return {"error": "Configuration documentation could not be produced for this file."}


def _cis(parsed, results) -> dict:
    """CIS Benchmark evaluation for the device's platform and version (empty when no benchmark applies)."""
    try:
        from .cis import evaluate_device
        return evaluate_device(parsed, results)
    except Exception:  # noqa: BLE001 - informative; never blocks the assessment
        import logging
        logging.getLogger("netaudit").exception("CIS evaluation failed for %s", getattr(parsed, "hostname", ""))
        return {}


def _with_cis_titles(audit):
    """Add recommendation titles from imported CIS PDFs to each device's CIS results (in memory, for reports)."""
    for d in audit.files:
        if d.cis and d.cis.get("results"):
            titles = db.cis_titles(d.cis["benchmark"])
            for r in d.cis["results"]:
                r["title"] = titles.get(r["id"], "")
    return audit


def _stig_checks(parsed) -> dict:
    """Built-in DISA STIG checks, run on the redacted configuration so no secret can reach a result text."""
    try:
        return builtin_stig.run_all("\n".join(redact_config(parsed.raw)), parsed.vendor)
    except Exception:  # noqa: BLE001 - STIG evaluation is informative; it never blocks the assessment
        return {}


def _build_audit(uploads: list[tuple[str, str]], profile: dict, profile_id: str) -> AuditResult:
    """CPU-bound assessment; executed in a worker thread so the API stays responsive."""
    config = profile["config"]
    enabled = config.get("enabled_rules", [])
    all_rules = config.get("all_rules", not bool(enabled))
    devices = []
    errors: list[str] = []
    for filename, content in uploads:
        parsed = parse_config(content, filename)
        run = run_rules(parsed)
        findings = attach_compliance_refs(apply_profile(profile, parsed, run.findings))
        mask_reused_secrets(content, findings)
        locate_evidence(content, findings)
        device_score, device_level = score_findings(findings)
        facts = dict(parsed.metadata.get("device_facts", {}))
        key = asset_key(parsed.vendor, facts, parsed.hostname, filename)
        for finding in findings:
            finding.fingerprint = fingerprint(key, finding)
            finding.remediation = remediation_advice(finding)
        device = DeviceSummary(filename=filename, vendor=parsed.vendor, hostname=parsed.hostname,
                               findings=findings, lines_parsed=len(parsed.lines),
                               risk_score=device_score, risk_level=device_level, device_facts=facts,
                               coverage=assess_device_coverage(parsed, findings, enabled, all_rules),
                               asset_key=key, config_sha256=hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(),
                               rule_results=(results := rule_outcomes(parsed, findings, run.findings, run.errors, enabled, all_rules)),
                               config_doc=_document(parsed), stig_checks=_stig_checks(parsed), cis=_cis(parsed, results))
        errors += [f"{filename}: rule family {fam} failed: {msg}" for fam, msg in run.errors.items()]
        devices.append(assign_finding_ids(device))
    counts = {s: 0 for s in ["Critical", "High", "Medium", "Low", "Informational"]}
    for d in devices:
        for f in d.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
    all_findings = [finding for device in devices for finding in device.findings]
    risk_score, risk_level = score_findings(all_findings)
    return AuditResult(audit_id=str(uuid4()), created_at=datetime.now(timezone.utc).isoformat(),
                       files=devices, total_findings=sum(counts.values()), severity_counts=counts,
                       risk_score=risk_score, risk_level=risk_level,
                       compliance_summary=compliance_counts(all_findings),
                       benchmark_summary=evaluate_audit(devices, enabled, all_rules),
                       coverage_summary=summarize_coverage(devices),
                       profile_id=profile_id, profile_name=profile["name"], engine_version=ENGINE_VERSION,
                       rule_outcomes=outcome_summary([r for d in devices for r in d.rule_results]), errors=errors)


@app.post("/api/audits", response_model=AuditResult)
async def create_audit(files: list[UploadFile] = File(...), profile_id: str = Form("default"),
                       project_id: str = Form("default"), actor=Depends(AUDIT_WRITERS)):
    if not files:
        raise HTTPException(400, "Upload at least one configuration file.")
    if len(files) > MAX_FILES:
        raise HTTPException(413, f"Maximum {MAX_FILES} files per audit.")
    profile = db.get_profile(profile_id)
    if not profile:
        raise HTTPException(404, "Audit profile not found.")
    if not db.get_project(project_id):
        raise HTTPException(404, "Project not found.")
    organization_id = require_project(actor, project_id)
    uploads = [await _read_config_upload(upload) for upload in files]
    names = unique_filenames([name for name, _ in uploads])
    uploads = [(name, content) for name, (_, content) in zip(names, uploads)]
    result = await run_in_threadpool(_build_audit, uploads, profile, profile_id)
    result = await run_in_threadpool(audit_service.enrich, result, uploads, organization_id, project_id)
    db.save_audit(result, project_id)
    await run_in_threadpool(audit_service.after_save, result, uploads, organization_id, project_id)
    db.log_activity(actor_name(actor), "CREATE_AUDIT", result.audit_id, f"project={project_id}", organization_id=organization_id)
    return result


from .scope import load_audit, org_scope, require_audit, require_project  # noqa: E402


@app.get("/api/audits")
def list_audits(limit: int = 50, project_id: str | None = None, user=Depends(ANY_ROLE)):
    if project_id:
        require_project(user, project_id)
        return {"audits": db.list_audits(limit, project_id)}
    scope = org_scope(user)
    allowed = None if scope is None else db.projects_in(scope)
    return {"audits": [a for a in db.list_audits(200, None) if allowed is None or a["project_id"] in allowed][:max(1, min(limit, 200))]}


def _validate_workflow_payload(payload: dict) -> None:
    allowed = {"status", "assigned_to", "analyst_note", "verification_status", "verification_evidence", "due_date"}
    if not payload or set(payload) - allowed:
        raise HTTPException(400, "Allowed fields: " + ", ".join(sorted(allowed)) + ".")
    if payload.get("status") is not None and payload["status"] not in WORKFLOW_STATUSES:
        raise HTTPException(422, "Invalid finding status.")
    if payload.get("verification_status") is not None and payload["verification_status"] not in VERIFICATION_STATUSES:
        raise HTTPException(422, "verification_status must be Pending, Submitted, Verified or Rejected.")


def _apply_workflow(finding, payload: dict) -> None:
    if payload.get("status") is not None:
        finding.status = payload["status"]
    if "assigned_to" in payload:
        finding.assigned_to = str(payload["assigned_to"])[:120]
    if "analyst_note" in payload:
        finding.analyst_note = str(payload["analyst_note"])[:2000]
    if payload.get("verification_status") is not None:
        finding.verification_status = payload["verification_status"]
    if "verification_evidence" in payload:
        finding.verification_evidence = str(payload["verification_evidence"])[:3000]
    if "due_date" in payload:
        value = str(payload["due_date"] or "")[:10]
        if value:
            try:
                datetime.strptime(value, "%Y-%m-%d")
            except ValueError:
                raise HTTPException(422, "due_date must be YYYY-MM-DD.")
        finding.due_date = value


def _update_findings(audit_id: str, select, payload: dict) -> tuple[AuditResult, str]:
    """Transactionally apply workflow changes to exactly one selected finding and re-score the audit."""
    _validate_workflow_payload(payload)
    outcome: dict = {}

    def mutate(result_json: str) -> AuditResult:
        audit = ensure_ids(AuditResult.model_validate_json(result_json))
        matches = [(d, f) for d in audit.files for f in d.findings if select(d, f)]
        if not matches:
            raise HTTPException(404, "Finding not found.")
        if len(matches) > 1:
            raise HTTPException(409, f"{len(matches)} findings match this rule and file. Update them individually by finding_id.")
        _apply_workflow(matches[0][1], payload)
        outcome["finding_id"] = matches[0][1].finding_id
        return rescore(audit)

    audit = db.mutate_audit(audit_id, mutate)
    if audit is None:
        raise HTTPException(404, "Audit not found.")
    return audit, outcome["finding_id"]


@app.patch("/api/audits/{audit_id}/findings/{finding_id}")
def update_finding(audit_id: str, finding_id: str, payload: dict = Body(...), actor=Depends(WORKFLOW_WRITERS)):
    require_audit(actor, audit_id)
    audit, fid = _update_findings(audit_id, lambda d, f: f.finding_id == finding_id, payload)
    return {"status": "updated", "audit_id": audit_id, "finding_id": fid,
            "risk_score": audit.risk_score, "risk_level": audit.risk_level}


@app.patch("/api/audits/{audit_id}/findings/{filename}/{rule_id}")
def update_finding_legacy(audit_id: str, filename: str, rule_id: str, payload: dict = Body(...),
                          actor=Depends(WORKFLOW_WRITERS)):
    """v1.5 route kept for compatibility; refuses ambiguous updates instead of changing every instance."""
    require_audit(actor, audit_id)
    audit, fid = _update_findings(audit_id, lambda d, f: d.filename == filename and f.rule_id == rule_id, payload)
    return {"status": "updated", "audit_id": audit_id, "rule_id": rule_id, "finding_id": fid,
            "risk_score": audit.risk_score, "risk_level": audit.risk_level}


def _evidence_dir() -> Path:
    return Path(os.getenv("NETAUDIT_EVIDENCE_DIR", str(Path(__file__).resolve().parents[1] / "data" / "evidence")))


def _evidence_content_ok(ext: str, raw: bytes) -> bool:
    if ext == ".png":
        return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return raw.startswith(b"\xff\xd8\xff")
    if ext == ".pdf":
        return raw.lstrip()[:5] == b"%PDF-"
    if _utf16(raw) is not None:
        return True
    try:
        raw.decode("utf-8")
        return b"\x00" not in raw
    except UnicodeDecodeError:
        return False


@app.post("/api/audits/{audit_id}/evidence")
async def upload_audit_evidence(audit_id: str, file: UploadFile = File(...), actor=Depends(AUDIT_WRITERS)):
    load_audit(audit_id, actor)
    project_id = db.audit_project(audit_id)
    if not project_id:
        raise HTTPException(404, "Audit project association not found.")
    filename = Path(file.filename or "evidence").name or "evidence"
    ext = Path(filename).suffix.lower()
    if ext not in EVIDENCE_TYPES:
        raise HTTPException(415, "Evidence types allowed: PNG, JPG, PDF, TXT, LOG.")
    raw = await file.read(EVIDENCE_MAX_BYTES + 1)
    if not raw:
        raise HTTPException(400, "Evidence file is empty.")
    if len(raw) > EVIDENCE_MAX_BYTES:
        raise HTTPException(413, "Evidence file exceeds the 10 MB limit.")
    if not _evidence_content_ok(ext, raw):
        raise HTTPException(415, f"File content does not match the {ext} file type.")
    evidence_id = "ev-" + uuid4().hex[:16]
    stored_name = evidence_id + ext
    directory = _evidence_dir()
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / stored_name
    target.write_bytes(raw)
    record = {"evidence_id": evidence_id, "audit_id": audit_id, "project_id": project_id, "filename": filename,
              "stored_name": stored_name, "content_type": EVIDENCE_TYPES[ext], "size_bytes": len(raw),
              "sha256": hashlib.sha256(raw).hexdigest(), "uploaded_by": actor_name(actor),
              "uploaded_at": datetime.now(timezone.utc).isoformat()}
    try:
        db.add_evidence(record)
    except Exception:
        target.unlink(missing_ok=True)
        raise
    db.log_activity(record["uploaded_by"], "UPLOAD_EVIDENCE", evidence_id, f"audit={audit_id}")
    record.pop("stored_name", None)
    return record


@app.get("/api/audits/{audit_id}/evidence")
def list_audit_evidence(audit_id: str, user=Depends(ANY_ROLE)):
    load_audit(audit_id, user)
    return {"evidence": db.list_evidence(audit_id)}


@app.get("/api/evidence/{evidence_id}/download")
def download_evidence(evidence_id: str, user=Depends(ANY_ROLE)):
    record = db.get_evidence(evidence_id)
    if not record:
        raise HTTPException(404, "Evidence not found.")
    try:
        require_project(user, record["project_id"])
    except HTTPException:
        raise HTTPException(404, "Evidence not found.")
    base = _evidence_dir().resolve()
    target = (base / record["stored_name"]).resolve()
    if target.parent != base or not target.is_file():
        raise HTTPException(404, "Evidence file is missing from local storage.")
    if hashlib.sha256(target.read_bytes()).hexdigest() != record["sha256"]:
        raise HTTPException(409, "Evidence integrity check failed: stored file does not match its recorded SHA-256.")
    ext = Path(record["stored_name"]).suffix.lower()
    return FileResponse(target, media_type=EVIDENCE_TYPES.get(ext, "application/octet-stream"),
                        filename=record["filename"], content_disposition_type="attachment",
                        headers={"X-Content-Type-Options": "nosniff"})


# =================================================================== profiles and benchmarks
@app.get("/api/profiles")
def list_audit_profiles(user=Depends(ANY_ROLE)):
    return {"profiles": db.list_profiles(), "available_rules": sorted(BUILTIN_RULES)}


@app.post("/api/profiles")
def create_audit_profile(payload: dict = Body(...), actor=Depends(ADMIN)):
    try:
        clean = validate_profile(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    profile_id = "custom-" + uuid4().hex[:12]
    db.save_profile(profile_id, clean["name"], clean["description"], clean["config"], False)
    return db.get_profile(profile_id)


@app.put("/api/profiles/{profile_id}")
def update_audit_profile(profile_id: str, payload: dict = Body(...), actor=Depends(ADMIN)):
    existing = db.get_profile(profile_id)
    if not existing:
        raise HTTPException(404, "Audit profile not found.")
    if existing["is_builtin"]:
        raise HTTPException(403, "Built-in profiles are read-only. Duplicate them into a custom profile.")
    try:
        clean = validate_profile(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    db.save_profile(profile_id, clean["name"], clean["description"], clean["config"], False)
    return db.get_profile(profile_id)


@app.delete("/api/profiles/{profile_id}")
def delete_audit_profile(profile_id: str, actor=Depends(ADMIN)):
    existing = db.get_profile(profile_id)
    if not existing:
        raise HTTPException(404, "Audit profile not found.")
    if existing["is_builtin"]:
        raise HTTPException(403, "Built-in profiles cannot be deleted.")
    db.delete_profile(profile_id)
    return {"status": "deleted", "profile_id": profile_id}


@app.get("/api/benchmarks")
def get_benchmark_profiles(user=Depends(ANY_ROLE)):
    return {"profiles": available_profiles()}


# =================================================================== inventory
@app.get("/api/inventory")
def get_inventory(user=Depends(ANY_ROLE)):
    devices = db.scoped_inventory(org_scope(user))
    return {"devices": devices, "count": len(devices),
            "retention": "Persistent SQLite metadata and fingerprints; raw configurations are not stored."}


@app.get("/api/inventory/{device_key:path}/history")
def get_device_history(device_key: str, user=Depends(ANY_ROLE)):
    history = db.scoped_history(org_scope(user), device_key)
    if not history:
        raise HTTPException(404, "Device history not found.")
    return {"device_key": device_key, "snapshots": history, "count": len(history)}


@app.get("/api/inventory/{device_key:path}/trend")
def get_device_trend(device_key: str, user=Depends(ANY_ROLE)):
    history = db.scoped_history(org_scope(user), device_key)
    if not history:
        raise HTTPException(404, "Device history not found.")
    return {"device_key": device_key, "trend": [
        {"observed_at": x["observed_at"], "risk_score": x["risk_score"],
         "risk_level": x["risk_level"], "findings": x["findings"]} for x in history]}


@app.patch("/api/inventory/{device_key:path}")
def update_device_metadata(device_key: str, payload: dict = Body(...), actor=Depends(AUDIT_WRITERS)):
    if set(payload) - {"owner", "location", "business_criticality", "exposure", "organization_id"}:
        raise HTTPException(400, "Only owner, location, business_criticality and exposure can be updated.")
    criticality = payload.get("business_criticality")
    if criticality is not None and criticality not in {"Unassigned", "Low", "Medium", "High", "Critical"}:
        raise HTTPException(422, "business_criticality must be Unassigned, Low, Medium, High or Critical.")
    exposure = payload.get("exposure")
    if exposure is not None and exposure not in EXPOSURE:
        raise HTTPException(422, "exposure must be one of: " + ", ".join(EXPOSURE) + ".")
    entries = [d for d in db.scoped_inventory(org_scope(actor)) if d["device_key"] == device_key.lower()]
    if payload.get("organization_id"):
        entries = [d for d in entries if d["organization_id"] == payload["organization_id"]]
    if not entries:
        raise HTTPException(404, "Device not found in inventory.")
    if len(entries) > 1:
        raise HTTPException(409, "This device exists in several organizations; include organization_id.")
    org = entries[0]["organization_id"]
    db.put_device_meta(org, device_key,
                       owner=str(payload["owner"])[:120] if "owner" in payload else None,
                       location=str(payload["location"])[:160] if "location" in payload else None,
                       business_criticality=criticality, exposure=exposure)
    db.log_activity(actor_name(actor), "UPDATE_DEVICE", device_key.lower(), organization_id=org)
    return {"status": "updated", "device_key": device_key.lower()}


# =================================================================== comparison and coverage
@app.post("/api/compare")
async def compare_configuration(baseline: UploadFile = File(...), current: UploadFile = File(...),
                                actor=Depends(AUDIT_WRITERS)):
    from .comparison import compare_configs
    (base_name, base_text), (curr_name, curr_text) = [await _read_config_upload(u) for u in (baseline, current)]
    try:
        return await run_in_threadpool(compare_configs, base_text, curr_text, base_name, curr_name)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/coverage/catalog")
def get_coverage_catalog(user=Depends(ANY_ROLE)):
    controls = []
    for vendor, catalog in list(CATALOGS.items()) + [("Unsupported platform", UNSUPPORTED_CATALOG)]:
        controls += [{"vendor": vendor, "control_id": row[0], "domain": row[1], "title": row[2], "rule_id": row[3],
                      "implementation": row[4], "applicability_pattern": row[5]} for row in catalog]
    return {"controls": controls}



@app.get("/api/audits/{audit_id}/coverage")
def get_audit_coverage(audit_id: str, user=Depends(ANY_ROLE)):
    audit = load_audit(audit_id, user)
    return {"audit_id": audit.audit_id, "summary": audit.coverage_summary,
            "devices": [{"filename": d.filename, "hostname": d.hostname, "vendor": d.vendor, "controls": d.coverage}
                        for d in audit.files]}


@app.get("/api/audits/{audit_id}", response_model=AuditResult)
def get_audit(audit_id: str, user=Depends(ANY_ROLE)):
    return load_audit(audit_id, user)


def _download(content, media_type: str, filename: str) -> Response:
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', **SECURITY_HEADERS})


@app.get("/api/audits/{audit_id}/csv")
def download_csv(audit_id: str, user=Depends(ANY_ROLE)):
    from .reporting import to_csv
    return _download(to_csv(load_audit(audit_id, user)), "text/csv", f"netaudit-{audit_id[:8]}.csv")


@app.get("/api/audits/{audit_id}/xlsx")
def download_xlsx(audit_id: str, user=Depends(ANY_ROLE)):
    from .reporting import to_xlsx
    return _download(to_xlsx(_with_cis_titles(load_audit(audit_id, user))),
                     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", f"netaudit-{audit_id[:8]}.xlsx")


@app.get("/api/audits/{audit_id}/pdf")
def download_pdf(audit_id: str, user=Depends(ANY_ROLE)):
    from .reporting import to_pdf
    return _download(to_pdf(_with_cis_titles(load_audit(audit_id, user))), "application/pdf", f"netaudit-{audit_id[:8]}.pdf")


@app.get("/api/audits/{audit_id}/report")
def download_report(audit_id: str, user=Depends(ANY_ROLE)):
    from .reporting import to_html
    return _download(to_html(_with_cis_titles(load_audit(audit_id, user))), "text/html", f"netaudit-{audit_id[:8]}-report.html")


# =================================================================== 2.0 routes
from .api_v2 import router as v2_router  # noqa: E402

app.include_router(v2_router)


# =================================================================== dashboard (single-process mode)
# When a built dashboard is available, the API also serves it, so one process on one address is all an
# analyst needs. API routes are registered above and always take precedence over the static mount.
import mimetypes

from starlette.staticfiles import StaticFiles

# Some Windows machines map .js to text/plain in the registry; with nosniff the browser would refuse to run
# the dashboard. Register the types explicitly instead of trusting the host.
for _ext, _type in {".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml",
                    ".woff2": "font/woff2", ".woff": "font/woff", ".json": "application/json", ".html": "text/html"}.items():
    mimetypes.add_type(_type, _ext)

UI_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
          "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


def dashboard_dir() -> Path | None:
    configured = os.getenv("NETAUDIT_STATIC_DIR")
    candidate = Path(configured) if configured else Path(__file__).resolve().parents[2] / "frontend" / "dist"
    return candidate if (candidate / "index.html").is_file() else None


class DashboardFiles(StaticFiles):
    """Static files with a strict CSP; hashed assets are cached, index.html never is."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        response.headers["Content-Security-Policy"] = UI_CSP
        response.headers["Cache-Control"] = ("public, max-age=31536000, immutable" if path.startswith("assets/")
                                             else "no-cache")
        return response


@app.get("/api/ui", include_in_schema=False)
def dashboard_status():
    """Public: lets the launcher and support staff see whether the dashboard is being served."""
    folder = dashboard_dir()
    return {"served": folder is not None, "version": __version__}


PUBLIC_PATHS.add("/api/ui")
if dashboard_dir() is not None:
    app.mount("/", DashboardFiles(directory=str(dashboard_dir()), html=True), name="dashboard")
