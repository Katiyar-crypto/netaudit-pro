"""NetAudit 2.0 persistence: versioned migrations and the tables behind the 2.0 features.

Mixed into `Database`. Migrations are ordered, recorded in `schema_migrations` and applied once; each runs in
one transaction. Nothing here stores raw configuration text or secrets.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _m1(c):
    """2.0.0 base: organization scope, suppressions, exposure, MFA, tamper-evident activity log."""
    c.executescript("""
    CREATE TABLE IF NOT EXISTS memberships (
        username TEXT NOT NULL, organization_id TEXT NOT NULL, created_at TEXT NOT NULL,
        PRIMARY KEY (username, organization_id),
        FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE,
        FOREIGN KEY (organization_id) REFERENCES organizations(organization_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS suppressions (
        suppression_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, rule_id TEXT NOT NULL,
        asset_key TEXT NOT NULL DEFAULT '', section TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK (status IN ('Accepted Risk','False Positive')),
        reason TEXT NOT NULL, expires_at TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL, created_at TEXT NOT NULL,
        approved_by TEXT NOT NULL DEFAULT '', approved_at TEXT NOT NULL DEFAULT '',
        active INTEGER NOT NULL DEFAULT 1,
        FOREIGN KEY (project_id) REFERENCES projects(project_id)
    );
    CREATE INDEX IF NOT EXISTS idx_suppressions_project ON suppressions(project_id, active);
    CREATE TABLE IF NOT EXISTS org_settings (
        organization_id TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL, updated_at TEXT NOT NULL,
        PRIMARY KEY (organization_id, key)
    );
    CREATE TABLE IF NOT EXISTS finding_index (
        audit_id TEXT NOT NULL, project_id TEXT NOT NULL, fingerprint TEXT NOT NULL, created_at TEXT NOT NULL,
        PRIMARY KEY (audit_id, fingerprint)
    );
    CREATE INDEX IF NOT EXISTS idx_finding_index_fp ON finding_index(project_id, fingerprint, created_at);
    """)
    cols = {r["name"] for r in c.execute("PRAGMA table_info(device_metadata)")}
    if "exposure" not in cols:
        c.execute("ALTER TABLE device_metadata ADD COLUMN exposure TEXT NOT NULL DEFAULT 'unknown'")
    cols = {r["name"] for r in c.execute("PRAGMA table_info(users)")}
    for name, ddl in (("mfa_secret", "TEXT NOT NULL DEFAULT ''"), ("mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
                      ("recovery_codes_json", "TEXT NOT NULL DEFAULT '[]'"), ("mfa_last_step", "INTEGER NOT NULL DEFAULT 0")):
        if name not in cols:
            c.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")
    cols = {r["name"] for r in c.execute("PRAGMA table_info(activity_logs)")}
    for name in ("organization_id", "prev_hash", "hash"):
        if name not in cols:
            c.execute(f"ALTER TABLE activity_logs ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
    # Existing non-admin users keep access to everything they could see before: membership in every organization.
    orgs = [r["organization_id"] for r in c.execute("SELECT organization_id FROM organizations")]
    for user in c.execute("SELECT username FROM users WHERE role != 'Admin'").fetchall():
        for org in orgs:
            c.execute("INSERT OR IGNORE INTO memberships(username, organization_id, created_at) VALUES (?,?,?)",
                      (user["username"], org, _now()))
    # Chain existing activity rows so the log is verifiable from here on.
    prev = ""
    for row in c.execute("SELECT * FROM activity_logs ORDER BY id").fetchall():
        digest = _event_hash(prev, row["occurred_at"], row["username"], row["action"], row["resource"], row["details"], row["organization_id"])
        c.execute("UPDATE activity_logs SET prev_hash=?, hash=? WHERE id=?", (prev, digest, row["id"]))
        prev = digest
    c.executescript("""
    CREATE TRIGGER IF NOT EXISTS activity_no_update BEFORE UPDATE ON activity_logs
        WHEN OLD.hash != '' BEGIN SELECT RAISE(ABORT, 'activity log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS activity_no_delete BEFORE DELETE ON activity_logs
        BEGIN SELECT RAISE(ABORT, 'activity log is append-only'); END;
    """)


def _m2(c):
    """Vulnerability intelligence bundles and trusted signing keys."""
    c.executescript("""
    CREATE TABLE IF NOT EXISTS intel_trusted_keys (
        key_id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL,
        added_by TEXT NOT NULL, added_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS intel_bundles (
        bundle_id TEXT PRIMARY KEY, bundle_version TEXT NOT NULL, created_at_source TEXT NOT NULL,
        imported_at TEXT NOT NULL, imported_by TEXT NOT NULL, sha256 TEXT NOT NULL, signer_key_id TEXT NOT NULL,
        manifest_json TEXT NOT NULL, records INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS intel_records (
        bundle_id TEXT NOT NULL, vuln_id TEXT NOT NULL, os_family TEXT NOT NULL, record_json TEXT NOT NULL,
        PRIMARY KEY (bundle_id, vuln_id, os_family),
        FOREIGN KEY (bundle_id) REFERENCES intel_bundles(bundle_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_intel_family ON intel_records(bundle_id, os_family);
    """)


def _m3(c):
    """Benchmarks (DISA STIG import), control bindings and manual reviews."""
    c.executescript("""
    CREATE TABLE IF NOT EXISTS benchmarks (
        benchmark_id TEXT PRIMARY KEY, framework TEXT NOT NULL, title TEXT NOT NULL, version TEXT NOT NULL,
        release_info TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL DEFAULT '', source_sha256 TEXT NOT NULL,
        imported_by TEXT NOT NULL, imported_at TEXT NOT NULL, controls INTEGER NOT NULL,
        UNIQUE (framework, title, version)
    );
    CREATE TABLE IF NOT EXISTS benchmark_controls (
        benchmark_id TEXT NOT NULL, control_id TEXT NOT NULL, group_id TEXT NOT NULL DEFAULT '',
        stig_id TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, severity TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '', check_text TEXT NOT NULL DEFAULT '', fix_text TEXT NOT NULL DEFAULT '',
        cci_json TEXT NOT NULL DEFAULT '[]', bindings_json TEXT NOT NULL DEFAULT '[]',
        PRIMARY KEY (benchmark_id, control_id),
        FOREIGN KEY (benchmark_id) REFERENCES benchmarks(benchmark_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS control_reviews (
        review_id TEXT PRIMARY KEY, audit_id TEXT NOT NULL, filename TEXT NOT NULL, benchmark_id TEXT NOT NULL,
        control_id TEXT NOT NULL, result TEXT NOT NULL CHECK (result IN ('PASS','FAIL','NOT_APPLICABLE')),
        justification TEXT NOT NULL, evidence_id TEXT NOT NULL DEFAULT '', reviewer TEXT NOT NULL, reviewed_at TEXT NOT NULL,
        UNIQUE (audit_id, filename, benchmark_id, control_id),
        FOREIGN KEY (audit_id) REFERENCES audits(audit_id)
    );
    """)


def _m4(c):
    """Device metadata becomes organization-scoped, so two organizations never share owner/criticality data."""
    cols = {r["name"] for r in c.execute("PRAGMA table_info(device_metadata)")}
    if "organization_id" in cols:
        return
    c.executescript("""
    CREATE TABLE device_metadata_v2 (
        organization_id TEXT NOT NULL, device_key TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '', business_criticality TEXT NOT NULL DEFAULT 'Unassigned',
        exposure TEXT NOT NULL DEFAULT 'unknown', updated_at TEXT NOT NULL,
        PRIMARY KEY (organization_id, device_key)
    );
    """)
    for row in c.execute("SELECT * FROM device_metadata").fetchall():
        org = c.execute("""SELECT p.organization_id FROM device_snapshots s JOIN audits a ON a.audit_id=s.audit_id
                           JOIN projects p ON p.project_id=a.project_id WHERE s.device_key=? ORDER BY s.id DESC LIMIT 1""",
                        (row["device_key"],)).fetchone()
        c.execute("INSERT OR REPLACE INTO device_metadata_v2 VALUES (?,?,?,?,?,?,?)",
                  (org["organization_id"] if org else "org-default", row["device_key"], row["owner"], row["location"],
                   row["business_criticality"], row["exposure"], row["updated_at"]))
    c.executescript("DROP TABLE device_metadata; ALTER TABLE device_metadata_v2 RENAME TO device_metadata;")


def _m5(c):
    """CIS recommendation titles, imported from the user's own benchmark PDF (never shipped with NetAudit)."""
    c.executescript("""
    CREATE TABLE IF NOT EXISTS cis_titles (
        benchmark_key TEXT NOT NULL, rec_id TEXT NOT NULL, title TEXT NOT NULL,
        PRIMARY KEY (benchmark_key, rec_id)
    );
    CREATE TABLE IF NOT EXISTS cis_imports (
        benchmark_key TEXT PRIMARY KEY, version TEXT NOT NULL, source_name TEXT NOT NULL, source_sha256 TEXT NOT NULL,
        imported_by TEXT NOT NULL, imported_at TEXT NOT NULL
    );
    """)


MIGRATIONS = [(1, "2.0 base", _m1), (2, "intelligence bundles", _m2), (3, "benchmarks", _m3), (4, "scoped device metadata", _m4),
              (5, "CIS benchmark titles", _m5)]


def _event_hash(prev, occurred_at, username, action, resource, details, organization_id) -> str:
    material = json.dumps([prev, occurred_at, username, action, resource, details, organization_id], separators=(",", ":"))
    return hashlib.sha256(material.encode()).hexdigest()


class V2Store:
    """Methods added to `Database`. Requires `self.connect()`."""

    # ------------------------------------------------------------------ migrations
    def migrate_v2(self):
        with self.connect() as c:
            c.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")
            applied = {r["version"] for r in c.execute("SELECT version FROM schema_migrations")}
        for version, name, fn in MIGRATIONS:
            if version in applied:
                continue
            with self.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                if c.execute("SELECT 1 FROM schema_migrations WHERE version=?", (version,)).fetchone():
                    continue
                fn(c)
                c.execute("INSERT INTO schema_migrations VALUES (?,?,?)", (version, name, _now()))

    def schema_version(self) -> int:
        with self.connect() as c:
            row = c.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        return row["v"] or 0

    # ------------------------------------------------------------------ organization scope
    def user_organizations(self, username: str) -> set[str]:
        with self.connect() as c:
            return {r["organization_id"] for r in c.execute("SELECT organization_id FROM memberships WHERE username=?", (username,))}

    def set_memberships(self, username: str, organization_ids: list[str]) -> None:
        with self.connect() as c:
            c.execute("DELETE FROM memberships WHERE username=?", (username,))
            for org in organization_ids:
                c.execute("INSERT INTO memberships VALUES (?,?,?)", (username, org, _now()))

    def project_organization(self, project_id: str) -> str | None:
        with self.connect() as c:
            row = c.execute("SELECT organization_id FROM projects WHERE project_id=?", (project_id,)).fetchone()
        return row["organization_id"] if row else None

    def projects_in(self, organization_ids: set[str] | None) -> set[str]:
        with self.connect() as c:
            rows = c.execute("SELECT project_id, organization_id FROM projects").fetchall()
        return {r["project_id"] for r in rows if organization_ids is None or r["organization_id"] in organization_ids}

    # ------------------------------------------------------------------ settings
    def get_setting(self, organization_id: str, key: str, default=None):
        with self.connect() as c:
            row = c.execute("SELECT value_json FROM org_settings WHERE organization_id=? AND key=?", (organization_id, key)).fetchone()
        return json.loads(row["value_json"]) if row else default

    def put_setting(self, organization_id: str, key: str, value) -> None:
        with self.connect() as c:
            c.execute("INSERT OR REPLACE INTO org_settings VALUES (?,?,?,?)", (organization_id, key, json.dumps(value), _now()))

    # ------------------------------------------------------------------ scoped device metadata
    def device_meta(self, organization_id: str, device_key: str) -> dict:
        with self.connect() as c:
            row = c.execute("SELECT * FROM device_metadata WHERE organization_id=? AND device_key=?",
                            (organization_id, device_key.lower())).fetchone()
        return dict(row) if row else {"owner": "", "location": "", "business_criticality": "Unassigned", "exposure": "unknown"}

    def put_device_meta(self, organization_id: str, device_key: str, **fields) -> None:
        current = self.device_meta(organization_id, device_key)
        current.update({k: v for k, v in fields.items() if v is not None})
        with self.connect() as c:
            c.execute("INSERT OR REPLACE INTO device_metadata(organization_id, device_key, owner, location, business_criticality, exposure, updated_at)"
                      " VALUES (?,?,?,?,?,?,?)", (organization_id, device_key.lower(), current["owner"], current["location"],
                                                  current["business_criticality"], current["exposure"], _now()))

    def scoped_inventory(self, organization_ids: set[str] | None) -> list[dict]:
        with self.connect() as c:
            rows = c.execute("""
                SELECT s.*, COALESCE(p.organization_id, 'org-default') AS organization_id, a.project_id FROM device_snapshots s
                JOIN audits a ON a.audit_id = s.audit_id LEFT JOIN projects p ON p.project_id = a.project_id
                ORDER BY s.id""").fetchall()
        latest: dict[tuple, dict] = {}
        for r in rows:
            if organization_ids is not None and r["organization_id"] not in organization_ids:
                continue
            latest[(r["organization_id"], r["device_key"])] = r
        out = []
        for (org, key), r in latest.items():
            meta = self.device_meta(org, key)
            out.append({"device_key": key, "organization_id": org, "project_id": r["project_id"], "vendor": r["vendor"],
                        "hostname": r["hostname"], "filename": r["filename"], "device_facts": json.loads(r["device_facts_json"]),
                        "risk_score": r["risk_score"], "risk_level": r["risk_level"], "findings": r["findings_count"],
                        "audit_id": r["audit_id"], "observed_at": r["observed_at"], "owner": meta["owner"],
                        "location": meta["location"], "business_criticality": meta["business_criticality"],
                        "exposure": meta.get("exposure", "unknown")})
        return sorted(out, key=lambda d: (d["vendor"], d["hostname"] or d["filename"]))

    def scoped_history(self, organization_ids: set[str] | None, device_key: str) -> list[dict]:
        with self.connect() as c:
            rows = c.execute("""
                SELECT s.*, COALESCE(p.organization_id, 'org-default') AS organization_id FROM device_snapshots s
                JOIN audits a ON a.audit_id = s.audit_id LEFT JOIN projects p ON p.project_id = a.project_id
                WHERE s.device_key=? ORDER BY s.observed_at, s.id""",
                             (device_key.lower(),)).fetchall()
        return [{"observed_at": r["observed_at"], "risk_score": r["risk_score"], "risk_level": r["risk_level"],
                 "findings": r["findings_count"], "audit_id": r["audit_id"], "filename": r["filename"],
                 "organization_id": r["organization_id"]}
                for r in rows if organization_ids is None or r["organization_id"] in organization_ids]

    # ------------------------------------------------------------------ suppressions
    def add_suppression(self, record: dict) -> dict:
        record = {"suppression_id": str(uuid.uuid4()), "created_at": _now(), "approved_by": "", "approved_at": "",
                  "active": 1, "asset_key": "", "section": "", "expires_at": "", **record}
        with self.connect() as c:
            c.execute("""INSERT INTO suppressions(suppression_id, project_id, rule_id, asset_key, section, status, reason,
                         expires_at, created_by, created_at, approved_by, approved_at, active)
                         VALUES (:suppression_id,:project_id,:rule_id,:asset_key,:section,:status,:reason,:expires_at,
                                 :created_by,:created_at,:approved_by,:approved_at,:active)""", record)
        return record

    def list_suppressions(self, project_ids: set[str] | None, active_only: bool = False) -> list[dict]:
        with self.connect() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM suppressions ORDER BY created_at DESC")]
        return [r for r in rows if (project_ids is None or r["project_id"] in project_ids) and (not active_only or r["active"])]

    def get_suppression(self, suppression_id: str) -> dict | None:
        with self.connect() as c:
            row = c.execute("SELECT * FROM suppressions WHERE suppression_id=?", (suppression_id,)).fetchone()
        return dict(row) if row else None

    def update_suppression(self, suppression_id: str, **fields) -> None:
        sets = ", ".join(f"{k}=?" for k in fields)
        with self.connect() as c:
            c.execute(f"UPDATE suppressions SET {sets} WHERE suppression_id=?", (*fields.values(), suppression_id))

    # ------------------------------------------------------------------ cross-audit tracking
    def index_findings(self, audit_id: str, project_id: str, created_at: str, fingerprints: list[str]) -> None:
        with self.connect() as c:
            c.executemany("INSERT OR IGNORE INTO finding_index VALUES (?,?,?,?)",
                          [(audit_id, project_id, fp, created_at) for fp in set(fingerprints) if fp])

    def first_seen(self, project_id: str, fingerprints: list[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        with self.connect() as c:
            for fp in set(fingerprints):
                row = c.execute("SELECT MIN(created_at) AS t FROM finding_index WHERE project_id=? AND fingerprint=?",
                                (project_id, fp)).fetchone()
                if row and row["t"]:
                    out[fp] = row["t"]
        return out

    # ------------------------------------------------------------------ MFA
    def mfa_state(self, username: str) -> dict:
        with self.connect() as c:
            row = c.execute("SELECT mfa_secret, mfa_enabled, recovery_codes_json, mfa_last_step FROM users WHERE username=?",
                            (username,)).fetchone()
        return dict(row) if row else {}

    def set_mfa(self, username: str, **fields) -> None:
        sets = ", ".join(f"{k}=?" for k in fields)
        with self.connect() as c:
            c.execute(f"UPDATE users SET {sets} WHERE username=?", (*fields.values(), username))

    # ------------------------------------------------------------------ tamper-evident activity log
    def log_event(self, username, action, resource, details="", organization_id=""):
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            last = c.execute("SELECT hash FROM activity_logs ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else ""
            at = _now()
            digest = _event_hash(prev, at, username, action, resource, details, organization_id)
            c.execute("INSERT INTO activity_logs(occurred_at, username, action, resource, details, organization_id, prev_hash, hash)"
                      " VALUES (?,?,?,?,?,?,?,?)", (at, username, action, resource, details, organization_id, prev, digest))

    def verify_activity_chain(self) -> dict:
        with self.connect() as c:
            rows = c.execute("SELECT * FROM activity_logs ORDER BY id").fetchall()
        prev = ""
        for r in rows:
            expected = _event_hash(prev, r["occurred_at"], r["username"], r["action"], r["resource"], r["details"], r["organization_id"])
            if r["prev_hash"] != prev or r["hash"] != expected:
                return {"valid": False, "events": len(rows), "first_bad_id": r["id"]}
            prev = r["hash"]
        return {"valid": True, "events": len(rows), "head": prev}

    def scoped_activity(self, organization_ids: set[str] | None, limit: int = 100) -> list[dict]:
        with self.connect() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT ?", (max(limit * 5, limit),))]
        if organization_ids is not None:
            rows = [r for r in rows if r["organization_id"] in organization_ids]
        return [{k: r[k] for k in ("occurred_at", "username", "action", "resource", "details", "organization_id")} for r in rows[:limit]]

    # ------------------------------------------------------------------ intelligence
    def add_trusted_key(self, key_id, name, public_key, added_by):
        with self.connect() as c:
            c.execute("INSERT OR REPLACE INTO intel_trusted_keys VALUES (?,?,?,?,?)", (key_id, name, public_key, added_by, _now()))

    def trusted_keys(self) -> list[dict]:
        with self.connect() as c:
            return [dict(r) for r in c.execute("SELECT * FROM intel_trusted_keys ORDER BY added_at")]

    def remove_trusted_key(self, key_id) -> bool:
        with self.connect() as c:
            return c.execute("DELETE FROM intel_trusted_keys WHERE key_id=?", (key_id,)).rowcount > 0

    def store_bundle(self, bundle: dict, records: list[tuple[str, str, dict]]) -> None:
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT INTO intel_bundles VALUES (?,?,?,?,?,?,?,?,?)",
                      (bundle["bundle_id"], bundle["bundle_version"], bundle["created_at_source"], _now(), bundle["imported_by"],
                       bundle["sha256"], bundle["signer_key_id"], json.dumps(bundle["manifest"]), len(records)))
            c.executemany("INSERT OR REPLACE INTO intel_records VALUES (?,?,?,?)",
                          [(bundle["bundle_id"], vid, fam, json.dumps(rec)) for vid, fam, rec in records])

    def list_bundles(self) -> list[dict]:
        with self.connect() as c:
            rows = [dict(r) for r in c.execute("SELECT bundle_id, bundle_version, created_at_source, imported_at, imported_by,"
                                                " sha256, signer_key_id, records, manifest_json FROM intel_bundles ORDER BY imported_at DESC")]
        for r in rows:
            r["manifest"] = json.loads(r.pop("manifest_json"))
        return rows

    def bundle_exists_sha(self, sha256: str) -> bool:
        with self.connect() as c:
            return c.execute("SELECT 1 FROM intel_bundles WHERE sha256=?", (sha256,)).fetchone() is not None

    def bundle_records(self, bundle_id: str, os_family: str) -> list[dict]:
        with self.connect() as c:
            return [json.loads(r["record_json"]) for r in
                    c.execute("SELECT record_json FROM intel_records WHERE bundle_id=? AND os_family=?", (bundle_id, os_family))]

    def get_bundle(self, bundle_id: str) -> dict | None:
        return next((b for b in self.list_bundles() if b["bundle_id"] == bundle_id), None)

    # ------------------------------------------------------------------ CIS titles
    def store_cis_titles(self, key: str, version: str, titles: dict[str, str], source_name: str, sha: str, actor: str) -> None:
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("DELETE FROM cis_titles WHERE benchmark_key=?", (key,))
            c.executemany("INSERT INTO cis_titles VALUES (?,?,?)", [(key, k, v) for k, v in titles.items()])
            c.execute("INSERT OR REPLACE INTO cis_imports VALUES (?,?,?,?,?,?)", (key, version, source_name, sha, actor, _now()))

    def cis_titles(self, key: str) -> dict[str, str]:
        with self.connect() as c:
            return {r["rec_id"]: r["title"] for r in c.execute("SELECT rec_id, title FROM cis_titles WHERE benchmark_key=?", (key,))}

    def cis_imports(self) -> dict[str, dict]:
        with self.connect() as c:
            return {r["benchmark_key"]: dict(r) for r in c.execute("SELECT * FROM cis_imports")}

    def delete_cis_titles(self, key: str) -> None:
        with self.connect() as c:
            c.execute("DELETE FROM cis_titles WHERE benchmark_key=?", (key,))
            c.execute("DELETE FROM cis_imports WHERE benchmark_key=?", (key,))

    # ------------------------------------------------------------------ benchmarks
    def store_benchmark(self, bench: dict, controls: list[dict]) -> None:
        with self.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT INTO benchmarks VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (bench["benchmark_id"], bench["framework"], bench["title"], bench["version"], bench["release_info"],
                       bench["platform"], bench["source_sha256"], bench["imported_by"], _now(), len(controls)))
            c.executemany("INSERT INTO benchmark_controls VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                          [(bench["benchmark_id"], x["control_id"], x["group_id"], x["stig_id"], x["title"], x["severity"],
                            x["description"], x["check_text"], x["fix_text"], json.dumps(x["cci"]), json.dumps(x.get("bindings", [])))
                           for x in controls])

    def list_benchmarks(self) -> list[dict]:
        with self.connect() as c:
            return [dict(r) for r in c.execute("SELECT * FROM benchmarks ORDER BY imported_at DESC")]

    def get_benchmark(self, benchmark_id: str) -> dict | None:
        with self.connect() as c:
            row = c.execute("SELECT * FROM benchmarks WHERE benchmark_id=?", (benchmark_id,)).fetchone()
        return dict(row) if row else None

    def find_benchmark(self, framework: str, title: str, version: str) -> dict | None:
        with self.connect() as c:
            row = c.execute("SELECT * FROM benchmarks WHERE framework=? AND title=? AND version=?", (framework, title, version)).fetchone()
        return dict(row) if row else None

    def delete_benchmark(self, benchmark_id: str) -> bool:
        with self.connect() as c:
            return c.execute("DELETE FROM benchmarks WHERE benchmark_id=?", (benchmark_id,)).rowcount > 0

    def benchmark_controls(self, benchmark_id: str) -> list[dict]:
        with self.connect() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM benchmark_controls WHERE benchmark_id=? ORDER BY stig_id, control_id",
                                               (benchmark_id,))]
        for r in rows:
            r["cci"] = json.loads(r.pop("cci_json"))
            r["bindings"] = json.loads(r.pop("bindings_json"))
        return rows

    def set_bindings(self, benchmark_id: str, control_id: str, rule_ids: list[str]) -> bool:
        with self.connect() as c:
            return c.execute("UPDATE benchmark_controls SET bindings_json=? WHERE benchmark_id=? AND control_id=?",
                             (json.dumps(sorted(set(rule_ids))), benchmark_id, control_id)).rowcount > 0

    def put_review(self, review: dict) -> dict:
        review = {"review_id": str(uuid.uuid4()), "reviewed_at": _now(), "evidence_id": "", **review}
        with self.connect() as c:
            c.execute("""INSERT INTO control_reviews VALUES (:review_id,:audit_id,:filename,:benchmark_id,:control_id,:result,
                         :justification,:evidence_id,:reviewer,:reviewed_at)
                         ON CONFLICT(audit_id, filename, benchmark_id, control_id) DO UPDATE SET result=excluded.result,
                         justification=excluded.justification, evidence_id=excluded.evidence_id, reviewer=excluded.reviewer,
                         reviewed_at=excluded.reviewed_at""", review)
        return review

    def delete_review(self, audit_id, filename, benchmark_id, control_id) -> bool:
        with self.connect() as c:
            return c.execute("DELETE FROM control_reviews WHERE audit_id=? AND filename=? AND benchmark_id=? AND control_id=?",
                             (audit_id, filename, benchmark_id, control_id)).rowcount > 0

    def reviews_for(self, audit_id: str, benchmark_id: str) -> dict[tuple, dict]:
        with self.connect() as c:
            rows = c.execute("SELECT * FROM control_reviews WHERE audit_id=? AND benchmark_id=?", (audit_id, benchmark_id)).fetchall()
        return {(r["filename"], r["control_id"]): dict(r) for r in rows}
