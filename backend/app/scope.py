"""Organization scope checks shared by every route. Out-of-scope objects are reported as not found."""
from __future__ import annotations

from fastapi import HTTPException

from .database import db
from .findings import ensure_ids
from .models import AuditResult


def org_scope(user: dict) -> set[str] | None:
    """Organizations the user may see; None means all (administrators and local single-user mode)."""
    if user.get("role") == "Admin":
        return None
    return db.user_organizations(user["username"])


def require_project(user: dict, project_id: str) -> str:
    """Return the project's organization, or 404 when it does not exist or is outside the user's organizations."""
    org = db.project_organization(project_id)
    scope = org_scope(user)
    if not org or (scope is not None and org not in scope):
        raise HTTPException(404, "Project not found.")
    return org


def require_audit(user: dict, audit_id: str) -> str:
    project_id = db.audit_project(audit_id)
    if not project_id or not db.get_audit(audit_id):
        raise HTTPException(404, "Audit not found.")
    try:
        require_project(user, project_id)
    except HTTPException:
        raise HTTPException(404, "Audit not found.")
    return project_id


def load_audit(audit_id: str, user: dict) -> AuditResult:
    require_audit(user, audit_id)
    return ensure_ids(AuditResult.model_validate_json(db.get_audit(audit_id)))
