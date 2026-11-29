"""NetAudit Pro launcher: one process serves the API and the dashboard, then opens the browser.

Used by start.bat / start.sh and as the entry point of the optional Windows executable.

  python run.py                 start on 127.0.0.1, first free port from 8000
  python run.py --port 9000     use a specific port
  python run.py --no-browser    do not open a browser window

Everything binds to 127.0.0.1 unless NETAUDIT_HOST is set. Exposing the tool to other machines
also requires enabling authentication (see README).
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)
HERE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def user_data_dir() -> Path:
    """Writable location for the database and evidence when running as a packaged executable."""
    base = os.getenv("LOCALAPPDATA") or os.getenv("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "NetAudit Pro"


def configure_environment() -> None:
    if FROZEN:
        # The bundle is unpacked to a temporary folder on every start; data must live elsewhere.
        data = user_data_dir()
        data.mkdir(parents=True, exist_ok=True)
        os.environ.setdefault("NETAUDIT_DB_PATH", str(data / "netaudit.db"))
        os.environ.setdefault("NETAUDIT_EVIDENCE_DIR", str(data / "evidence"))
        os.environ.setdefault("NETAUDIT_STATIC_DIR", str(HERE / "dashboard"))
    else:
        sys.path.insert(0, str(HERE))


def port_is_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def pick_port(host: str, wanted: int | None) -> int:
    if wanted:
        if not port_is_free(host, wanted):
            sys.exit(f"Port {wanted} is already in use. Close the program using it or choose another port with --port.")
        return wanted
    for port in range(8000, 8021):
        if port_is_free(host, port):
            return port
    sys.exit("Ports 8000 to 8020 are all in use. Choose a free port with --port.")


def open_when_ready(url: str) -> None:
    for _ in range(120):
        try:
            with urllib.request.urlopen(url + "api/health", timeout=1) as r:
                if r.status == 200:
                    webbrowser.open(url)
                    return
        except Exception:
            time.sleep(0.5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Start NetAudit Pro.")
    parser.add_argument("--port", type=int, default=int(os.getenv("NETAUDIT_PORT", "0")) or None)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    configure_environment()
    host = os.getenv("NETAUDIT_HOST", "127.0.0.1")
    auth_on = os.getenv("NETAUDIT_AUTH_ENABLED", "false").strip().lower() in {"1", "true", "yes"}
    if host not in ("127.0.0.1", "localhost", "::1") and not auth_on:
        sys.exit(f"NETAUDIT_HOST={host} would expose NetAudit Pro to other computers without sign-in. "
                 "Enable sign-in first (see netaudit-settings.example.bat), or remove NETAUDIT_HOST.")
    port = pick_port(host, args.port)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/"
    # Same-origin dashboard; keep the dev server origin allowed for developers.
    os.environ.setdefault("NETAUDIT_CORS_ORIGINS", f"http://localhost:5173,{url.rstrip('/')}")

    import uvicorn
    from app import __version__
    from app.main import app, dashboard_dir

    print(f"\n  NetAudit Pro {__version__}")
    if dashboard_dir() is None:
        print("  The dashboard build was not found, so only the API is available.")
        print("  Use the release ZIP (it includes frontend/dist) or run 'npm ci' and 'npm run build' in the frontend folder.")
    print(f"  Open {url} in your browser.")
    if FROZEN:
        print(f"  Data folder: {user_data_dir()}")
    print("  Press Ctrl+C in this window to stop.\n", flush=True)

    if not args.no_browser:
        threading.Thread(target=open_when_ready, args=(url,), daemon=True).start()
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
