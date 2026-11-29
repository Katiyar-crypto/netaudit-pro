"""SQLite persistence for audit metadata and device snapshots.

Raw configuration contents are deliberately never stored.
"""
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone

from .db_v2 import V2Store

DEFAULT_DB = Path(__file__).resolve().parents[1] / "data" / "netaudit.db"

class Database(V2Store):
    def __init__(self, path=None):
        self.path = Path(path or os.getenv("NETAUDIT_DB_PATH", str(DEFAULT_DB)))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def _open(self, autocommit: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None if autocommit else "")
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def connect(self):
        """Transaction-scoped connection that is always closed (commit on success, rollback on error)."""
        conn = self._open()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        with self.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS audits (
                audit_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, result_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS device_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_key TEXT NOT NULL, audit_id TEXT NOT NULL,
                observed_at TEXT NOT NULL, vendor TEXT NOT NULL,
                hostname TEXT, filename TEXT NOT NULL, device_facts_json TEXT NOT NULL,
                config_fingerprint TEXT, risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL, findings_count INTEGER NOT NULL,
                FOREIGN KEY(audit_id) REFERENCES audits(audit_id)
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_device_time
                ON device_snapshots(device_key, observed_at);
            CREATE TABLE IF NOT EXISTS device_metadata (
                device_key TEXT PRIMARY KEY, owner TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                business_criticality TEXT NOT NULL DEFAULT 'Unassigned',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_profiles (
                profile_id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
                config_json TEXT NOT NULL, is_builtin INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, display_name TEXT NOT NULL,
                role TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
                username TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_activity_time ON activity_logs(occurred_at);
            CREATE TABLE IF NOT EXISTS organizations (
                organization_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS projects (
                project_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL,
                name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(organization_id,name),
                FOREIGN KEY(organization_id) REFERENCES organizations(organization_id)
            );
            CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(organization_id);
            CREATE TABLE IF NOT EXISTS evidence_files (
                evidence_id TEXT PRIMARY KEY, audit_id TEXT NOT NULL, project_id TEXT NOT NULL,
                filename TEXT NOT NULL, stored_name TEXT NOT NULL, content_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, uploaded_by TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                FOREIGN KEY(audit_id) REFERENCES audits(audit_id),
                FOREIGN KEY(project_id) REFERENCES projects(project_id)
            );
            CREATE INDEX IF NOT EXISTS idx_evidence_audit ON evidence_files(audit_id);
            CREATE TABLE IF NOT EXISTS login_throttle (
                throttle_key TEXT PRIMARY KEY, failures_json TEXT NOT NULL DEFAULT '[]',
                locked_until REAL NOT NULL DEFAULT 0
            );
            """)
            audit_columns={row["name"] for row in c.execute("PRAGMA table_info(audits)").fetchall()}
            if "project_id" not in audit_columns:
                c.execute("ALTER TABLE audits ADD COLUMN project_id TEXT NOT NULL DEFAULT 'default'")
            # v1.6.0: summary columns so listings never parse full audit JSON.
            added_summary = False
            for column, ddl in (("file_count", "INTEGER NOT NULL DEFAULT 0"), ("total_findings", "INTEGER NOT NULL DEFAULT 0"),
                                ("risk_score", "INTEGER NOT NULL DEFAULT 0"), ("risk_level", "TEXT NOT NULL DEFAULT 'Low'"),
                                ("profile_name", "TEXT NOT NULL DEFAULT ''")):
                if column not in audit_columns:
                    c.execute(f"ALTER TABLE audits ADD COLUMN {column} {ddl}")
                    added_summary = True
            if added_summary:
                for row in c.execute("SELECT audit_id, result_json FROM audits").fetchall():
                    payload = json.loads(row["result_json"])
                    c.execute("UPDATE audits SET file_count=?, total_findings=?, risk_score=?, risk_level=?, profile_name=? WHERE audit_id=?",
                              (len(payload.get("files", [])), payload.get("total_findings", 0), payload.get("risk_score", 0),
                               payload.get("risk_level", "Low"), payload.get("profile_name", ""), row["audit_id"]))
            c.execute("CREATE INDEX IF NOT EXISTS idx_audits_project_time ON audits(project_id, created_at)")
            user_columns={row["name"] for row in c.execute("PRAGMA table_info(users)").fetchall()}
            if "token_version" not in user_columns:
                c.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0")
            if "password_changed_at" not in user_columns:
                c.execute("ALTER TABLE users ADD COLUMN password_changed_at TEXT NOT NULL DEFAULT ''")
        conn = self._open(autocommit=True)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        finally:
            conn.close()
        self.migrate_v2()

    @staticmethod
    def device_key(device):
        facts = device.device_facts or {}
        identity = facts.get("serial_number") or facts.get("hostname") or device.hostname or device.filename
        return f"{device.vendor}:{identity}".lower()

    @staticmethod
    def _summary(audit):
        return (len(audit.files), audit.total_findings, audit.risk_score, audit.risk_level, audit.profile_name)

    def save_audit(self, audit, project_id="default"):
        payload = audit.model_dump_json()
        with self.connect() as c:
            c.execute("""INSERT INTO audits(audit_id, created_at, result_json, project_id, file_count, total_findings,
                         risk_score, risk_level, profile_name) VALUES(?,?,?,?,?,?,?,?,?)""",
                      (audit.audit_id, audit.created_at, payload, project_id, *self._summary(audit)))
            for device in audit.files:
                facts = device.device_facts or {}
                c.execute("""INSERT INTO device_snapshots
                    (device_key,audit_id,observed_at,vendor,hostname,filename,device_facts_json,
                     config_fingerprint,risk_score,risk_level,findings_count)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (self.device_key(device), audit.audit_id, audit.created_at, device.vendor,
                     device.hostname, device.filename, json.dumps(facts),
                     facts.get("config_sha256") or facts.get("sha256"), device.risk_score,
                     device.risk_level, len(device.findings)))

    def get_audit(self, audit_id):
        with self.connect() as c:
            row = c.execute("SELECT result_json FROM audits WHERE audit_id=?", (audit_id,)).fetchone()
        return row["result_json"] if row else None

    def update_audit(self, audit):
        with self.connect() as c:
            c.execute("UPDATE audits SET result_json=?, file_count=?, total_findings=?, risk_score=?, risk_level=?, profile_name=? WHERE audit_id=?",
                      (audit.model_dump_json(), *self._summary(audit), audit.audit_id))

    def mutate_audit(self, audit_id, mutate):
        """Atomic read-modify-write of one audit.

        ``mutate(result_json) -> audit`` runs inside a ``BEGIN IMMEDIATE`` transaction,
        so concurrent workers can never overwrite each other's finding updates.
        Returns the mutated audit, or None if the audit does not exist.
        """
        conn = self._open(autocommit=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT result_json FROM audits WHERE audit_id=?", (audit_id,)).fetchone()
            if not row:
                conn.execute("ROLLBACK")
                return None
            try:
                audit = mutate(row["result_json"])
            except Exception:
                conn.execute("ROLLBACK")
                raise
            conn.execute("UPDATE audits SET result_json=?, file_count=?, total_findings=?, risk_score=?, risk_level=?, profile_name=? WHERE audit_id=?",
                         (audit.model_dump_json(), *self._summary(audit), audit_id))
            conn.execute("COMMIT")
            return audit
        finally:
            conn.close()

    def list_audits(self, limit=50, project_id=None):
        limit = max(1, min(int(limit), 200))
        columns = "audit_id,created_at,project_id,file_count,total_findings,risk_score,risk_level,profile_name"
        with self.connect() as c:
            if project_id:
                rows=c.execute(f"SELECT {columns} FROM audits WHERE project_id=? ORDER BY created_at DESC LIMIT ?",
                               (project_id, limit)).fetchall()
            else:
                rows=c.execute(f"SELECT {columns} FROM audits ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [{"audit_id":r["audit_id"],"created_at":r["created_at"],"files":r["file_count"],
                 "findings":r["total_findings"],"risk_score":r["risk_score"],"risk_level":r["risk_level"],
                 "profile_name":r["profile_name"],"project_id":r["project_id"]} for r in rows]

    def save_profile(self, profile_id, name, description, config, is_builtin=False):
        now=datetime.now(timezone.utc).isoformat()
        with self.connect() as c:
            c.execute("""INSERT INTO audit_profiles(profile_id,name,description,config_json,is_builtin,updated_at)
                VALUES(?,?,?,?,?,?) ON CONFLICT(profile_id) DO UPDATE SET name=excluded.name,
                description=excluded.description,config_json=excluded.config_json,
                is_builtin=excluded.is_builtin,updated_at=excluded.updated_at""",
                (profile_id,name,description,json.dumps(config),1 if is_builtin else 0,now))

    def get_profile(self, profile_id):
        with self.connect() as c:
            row=c.execute("SELECT * FROM audit_profiles WHERE profile_id=?",(profile_id,)).fetchone()
        if not row: return None
        return {"profile_id":row["profile_id"],"name":row["name"],"description":row["description"],
                "config":json.loads(row["config_json"]),"is_builtin":bool(row["is_builtin"]),
                "updated_at":row["updated_at"]}

    def list_profiles(self):
        with self.connect() as c:
            rows=c.execute("SELECT * FROM audit_profiles ORDER BY is_builtin DESC,name").fetchall()
        return [{"profile_id":r["profile_id"],"name":r["name"],"description":r["description"],
                 "config":json.loads(r["config_json"]),"is_builtin":bool(r["is_builtin"]),
                 "updated_at":r["updated_at"]} for r in rows]

    def delete_profile(self, profile_id):
        with self.connect() as c:
            cur=c.execute("DELETE FROM audit_profiles WHERE profile_id=? AND is_builtin=0",(profile_id,))
            return cur.rowcount > 0

    def inventory(self):
        return self.scoped_inventory(None)

    def _snapshot(self, row, meta=None):
        return {"device_key":row["device_key"],"vendor":row["vendor"],"hostname":row["hostname"],
                "filename":row["filename"],"device_facts":json.loads(row["device_facts_json"]),
                "risk_score":row["risk_score"],"risk_level":row["risk_level"],
                "findings":row["findings_count"],"audit_id":row["audit_id"],
                "observed_at":row["observed_at"],
                "owner":meta["owner"] if meta else "",
                "location":meta["location"] if meta else "",
                "business_criticality":meta["business_criticality"] if meta else "Unassigned"}

    def history(self, device_key):
        with self.connect() as c:
            rows=c.execute("SELECT * FROM device_snapshots WHERE device_key=? ORDER BY observed_at,id",
                           (device_key.lower(),)).fetchall()
        return [self._snapshot(r) for r in rows]

    def update_metadata(self, device_key, owner="", location="", business_criticality="Unassigned", exposure=None,
                        organization_id=None):
        """Organization-scoped since 2.0; defaults to the organization of the device's latest audit."""
        with self.connect() as c:
            row = c.execute("""SELECT COALESCE(p.organization_id, 'org-default') AS organization_id FROM device_snapshots s
                               JOIN audits a ON a.audit_id=s.audit_id LEFT JOIN projects p ON p.project_id=a.project_id
                               WHERE s.device_key=? ORDER BY s.id DESC LIMIT 1""",
                            (device_key.lower(),)).fetchone()
        if not row:
            return False
        self.put_device_meta(organization_id or row["organization_id"], device_key, owner=owner, location=location,
                             business_criticality=business_criticality, exposure=exposure)
        return True

    def seed_workspace(self):
        now=datetime.now(timezone.utc).isoformat()
        with self.connect() as c:
            c.execute("INSERT OR IGNORE INTO organizations(organization_id,name,created_at) VALUES('org-default','Default Organization',?)",(now,))
            c.execute("INSERT OR IGNORE INTO projects(project_id,organization_id,name,description,created_at) VALUES('default','org-default','General','Default workspace for existing audits',?)",(now,))

    def create_organization(self, name):
        org_id="org-"+uuid.uuid4().hex[:12]
        now=datetime.now(timezone.utc).isoformat()
        try:
            with self.connect() as c:
                c.execute("INSERT INTO organizations(organization_id,name,created_at) VALUES(?,?,?)",(org_id,name,now))
            return self.get_organization(org_id)
        except sqlite3.IntegrityError:
            return None

    def get_organization(self, organization_id):
        with self.connect() as c:
            row=c.execute("SELECT organization_id,name,created_at FROM organizations WHERE organization_id=?",(organization_id,)).fetchone()
        return dict(row) if row else None

    def list_organizations(self):
        with self.connect() as c:
            rows=c.execute("SELECT o.organization_id,o.name,o.created_at,COUNT(p.project_id) AS project_count FROM organizations o LEFT JOIN projects p ON p.organization_id=o.organization_id GROUP BY o.organization_id ORDER BY o.name").fetchall()
        return [dict(r) for r in rows]

    def create_project(self, organization_id, name, description=""):
        if not self.get_organization(organization_id): return None
        project_id="prj-"+uuid.uuid4().hex[:12]
        now=datetime.now(timezone.utc).isoformat()
        try:
            with self.connect() as c:
                c.execute("INSERT INTO projects(project_id,organization_id,name,description,created_at) VALUES(?,?,?,?,?)",
                          (project_id,organization_id,name,description,now))
            return self.get_project(project_id)
        except sqlite3.IntegrityError:
            return None

    def get_project(self, project_id):
        with self.connect() as c:
            row=c.execute("""SELECT p.project_id,p.organization_id,o.name AS organization_name,
                p.name,p.description,p.created_at FROM projects p JOIN organizations o
                ON o.organization_id=p.organization_id WHERE p.project_id=?""",(project_id,)).fetchone()
        return dict(row) if row else None

    def list_projects(self, organization_id=None):
        with self.connect() as c:
            if organization_id:
                rows=c.execute("""SELECT p.project_id,p.organization_id,o.name AS organization_name,
                    p.name,p.description,p.created_at FROM projects p JOIN organizations o
                    ON o.organization_id=p.organization_id WHERE p.organization_id=? ORDER BY p.name""",(organization_id,)).fetchall()
            else:
                rows=c.execute("""SELECT p.project_id,p.organization_id,o.name AS organization_name,
                    p.name,p.description,p.created_at FROM projects p JOIN organizations o
                    ON o.organization_id=p.organization_id ORDER BY o.name,p.name""").fetchall()
        return [dict(r) for r in rows]

    def audit_project(self, audit_id):
        with self.connect() as c:
            row=c.execute("SELECT project_id FROM audits WHERE audit_id=?",(audit_id,)).fetchone()
        return row["project_id"] if row else None

    def add_evidence(self, evidence):
        with self.connect() as c:
            c.execute("""INSERT INTO evidence_files(evidence_id,audit_id,project_id,filename,stored_name,
                content_type,size_bytes,sha256,uploaded_by,uploaded_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (evidence["evidence_id"],evidence["audit_id"],evidence["project_id"],evidence["filename"],
                 evidence["stored_name"],evidence["content_type"],evidence["size_bytes"],evidence["sha256"],
                 evidence["uploaded_by"],evidence["uploaded_at"]))

    def list_evidence(self, audit_id):
        with self.connect() as c:
            rows=c.execute("""SELECT evidence_id,audit_id,project_id,filename,content_type,size_bytes,
                sha256,uploaded_by,uploaded_at FROM evidence_files WHERE audit_id=? ORDER BY uploaded_at DESC""",
                (audit_id,)).fetchall()
        return [dict(r) for r in rows]

    def get_evidence(self, evidence_id):
        with self.connect() as c:
            row=c.execute("SELECT * FROM evidence_files WHERE evidence_id=?",(evidence_id,)).fetchone()
        return dict(row) if row else None

    def executive_summary(self, project_id=None, project_ids=None):
        with self.connect() as c:
            if project_id:
                rows=c.execute("SELECT result_json FROM audits WHERE project_id=? ORDER BY created_at",(project_id,)).fetchall()
                project=self.get_project(project_id)
                if not project: return None
            else:
                rows=[r for r in c.execute("SELECT result_json, project_id FROM audits ORDER BY created_at").fetchall()
                      if project_ids is None or r["project_id"] in project_ids]
                project=None
        severity={k:0 for k in ["Critical","High","Medium","Low","Informational"]}
        risk=[]; audit_count=0; device_count=0; finding_count=0; workflow={}
        for row in rows:
            payload=json.loads(row["result_json"]); audit_count+=1
            risk.append({"audit_id":payload.get("audit_id"),"created_at":payload.get("created_at"),"risk_score":payload.get("risk_score",0),"risk_level":payload.get("risk_level","Low")})
            for device in payload.get("files",[]):
                device_count+=1
                for finding in device.get("findings",[]):
                    finding_count+=1
                    sev=finding.get("severity","Informational"); severity[sev]=severity.get(sev,0)+1
                    status=finding.get("status","Open"); workflow[status]=workflow.get(status,0)+1
        average=round(sum(x["risk_score"] for x in risk)/len(risk)) if risk else 0
        return {"project":project,"audit_count":audit_count,"device_count":device_count,
                "finding_count":finding_count,"severity_counts":severity,"workflow_counts":workflow,
                "average_risk_score":average,"risk_trend":risk[-20:]}

    def create_user(self, username, display_name, role, salt, password_hash, organizations=None):
        """New users join the given organizations; by default only the default organization (if it exists)."""
        now=datetime.now(timezone.utc).isoformat()
        try:
            with self.connect() as c:
                c.execute("INSERT INTO users(username,display_name,role,salt,password_hash,active,created_at) VALUES(?,?,?,?,?,1,?)",
                          (username,display_name,role,salt,password_hash,now))
                orgs = organizations if organizations is not None else [
                    r["organization_id"] for r in c.execute("SELECT organization_id FROM organizations WHERE organization_id='org-default'")]
                for org in orgs:
                    c.execute("INSERT OR IGNORE INTO memberships(username, organization_id, created_at) VALUES (?,?,?)", (username, org, now))
            return self.get_user(username)
        except sqlite3.IntegrityError:
            return None

    def get_user(self, username):
        with self.connect() as c:
            row=c.execute("SELECT username,display_name,role,salt,password_hash,active,created_at,token_version,password_changed_at FROM users WHERE username=?",
                          (username,)).fetchone()
        return dict(row) if row else None

    def set_password(self, username, salt, password_hash):
        """Store a new password hash and invalidate every outstanding session for the user."""
        now=datetime.now(timezone.utc).isoformat()
        with self.connect() as c:
            cur=c.execute("UPDATE users SET salt=?, password_hash=?, token_version=token_version+1, password_changed_at=? WHERE username=?",
                          (salt,password_hash,now,username))
            return cur.rowcount > 0

    def revoke_sessions(self, username):
        with self.connect() as c:
            cur=c.execute("UPDATE users SET token_version=token_version+1 WHERE username=?",(username,))
            return cur.rowcount > 0

    def list_users(self):
        with self.connect() as c:
            rows=c.execute("SELECT username,display_name,role,active,created_at FROM users ORDER BY username").fetchall()
        return [dict(r) for r in rows]

    def update_user(self, username, role=None, active=None, display_name=None):
        fields=[]; values=[]
        if role is not None: fields.append("role=?"); values.append(role)
        if active is not None: fields.append("active=?"); values.append(1 if active else 0)
        if display_name is not None: fields.append("display_name=?"); values.append(display_name)
        if not fields: return self.get_user(username)
        if role is not None or active is not None:
            fields.append("token_version=token_version+1")  # role change / deactivation ends live sessions
        values.append(username)
        with self.connect() as c:
            cur=c.execute("UPDATE users SET "+",".join(fields)+" WHERE username=?",values)
            if not cur.rowcount: return None
        return self.get_user(username)

    # ---- login throttle persistence (survives API restarts)
    def throttle_get(self, key):
        with self.connect() as c:
            row = c.execute("SELECT failures_json, locked_until FROM login_throttle WHERE throttle_key=?", (key,)).fetchone()
        return (json.loads(row["failures_json"]), row["locked_until"]) if row else ([], 0.0)

    def throttle_put(self, key, failures, locked_until):
        with self.connect() as c:
            c.execute("""INSERT INTO login_throttle(throttle_key, failures_json, locked_until) VALUES(?,?,?)
                ON CONFLICT(throttle_key) DO UPDATE SET failures_json=excluded.failures_json, locked_until=excluded.locked_until""",
                      (key, json.dumps(failures), locked_until))

    def throttle_clear(self, key=None):
        with self.connect() as c:
            if key is None:
                c.execute("DELETE FROM login_throttle")
            else:
                c.execute("DELETE FROM login_throttle WHERE throttle_key=?", (key,))

    def log_activity(self, username, action, resource, details="", organization_id=""):
        self.log_event(username, action, resource, str(details)[:1000], organization_id or "")

    def list_activity(self, limit=100):
        with self.connect() as c:
            rows=c.execute("SELECT occurred_at,username,action,resource,details FROM activity_logs ORDER BY id DESC LIMIT ?",
                           (max(1,min(int(limit),500)),)).fetchall()
        return [dict(r) for r in rows]

db = Database()
db.seed_workspace()
