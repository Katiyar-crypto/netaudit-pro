"""v1.7.1 single-process mode: the API serves the dashboard safely, and the launcher picks a free port."""
import socket

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient


@pytest.fixture()
def ui_dir(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text('<!doctype html><script type="module" src="/assets/app-1.js"></script>')
    (tmp_path / "assets" / "app-1.js").write_text("console.log(1)")
    (tmp_path / "assets" / "font-1.woff2").write_bytes(b"wOF2")
    return tmp_path


def _client(ui_dir):
    from app.main import DashboardFiles
    app = FastAPI()

    @app.get("/api/thing")
    def thing():
        return {"ok": True}
    app.mount("/", DashboardFiles(directory=str(ui_dir), html=True), name="ui")
    return TestClient(app)


def test_dashboard_index_has_strict_csp_and_is_not_cached(ui_dir):
    r = _client(ui_dir).get("/")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-eval" not in csp
    assert "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
    assert r.headers["cache-control"] == "no-cache"


def test_dashboard_assets_have_correct_types_and_long_cache(ui_dir):
    c = _client(ui_dir)
    js = c.get("/assets/app-1.js")
    # Must not depend on the host's registry: Windows sometimes maps .js to text/plain.
    assert js.headers["content-type"].startswith("text/javascript")
    assert "immutable" in js.headers["cache-control"]
    assert c.get("/assets/font-1.woff2").headers["content-type"] == "font/woff2"


def test_api_routes_take_precedence_over_dashboard(ui_dir):
    c = _client(ui_dir)
    assert c.get("/api/thing").json() == {"ok": True}
    assert c.get("/missing.js").status_code == 404


def test_dashboard_dir_requires_an_index(tmp_path, monkeypatch):
    from app.main import dashboard_dir
    monkeypatch.setenv("NETAUDIT_STATIC_DIR", str(tmp_path))
    assert dashboard_dir() is None
    (tmp_path / "index.html").write_text("x")
    assert dashboard_dir() == tmp_path


def test_ui_status_is_public_and_reports_version():
    from app import __version__
    from app.main import app
    body = TestClient(app).get("/api/ui").json()
    assert body["version"] == __version__ and isinstance(body["served"], bool)


def test_launcher_skips_busy_port():
    import run
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        taken = busy.getsockname()[1]
        assert not run.port_is_free("127.0.0.1", taken)
        with pytest.raises(SystemExit):
            run.pick_port("127.0.0.1", taken)
    assert 8000 <= run.pick_port("127.0.0.1", None) <= 8020


def test_launcher_refuses_network_exposure_without_sign_in(monkeypatch):
    import run
    monkeypatch.setenv("NETAUDIT_HOST", "0.0.0.0")
    monkeypatch.setenv("NETAUDIT_AUTH_ENABLED", "false")
    monkeypatch.setattr("sys.argv", ["run.py", "--no-browser"])
    with pytest.raises(SystemExit) as exc:
        run.main()
    assert "without sign-in" in str(exc.value)
