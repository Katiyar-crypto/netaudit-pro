"""Test isolation: every test session uses a throw-away database and evidence store."""
import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="netaudit-tests-")
os.environ.setdefault("NETAUDIT_DB_PATH", os.path.join(_TMP, "netaudit.db"))
os.environ.setdefault("NETAUDIT_EVIDENCE_DIR", os.path.join(_TMP, "evidence"))
os.environ["NETAUDIT_AUTH_ENABLED"] = "false"
os.environ.pop("NETAUDIT_ADMIN_USERNAME", None)
os.environ.pop("NETAUDIT_ADMIN_PASSWORD", None)
