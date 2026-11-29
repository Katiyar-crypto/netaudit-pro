#!/usr/bin/env sh
# NetAudit Pro for Linux and macOS: first run sets up Python packages, later runs start at once.
set -e
cd "$(dirname "$0")"
VENV=backend/.venv
MARKER="$VENV/netaudit-requirements.txt"
if [ ! -x "$VENV/bin/python" ]; then
  PY=$(command -v python3 || command -v python || true)
  if [ -z "$PY" ] || ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "Python 3.10 or newer is required."; exit 1
  fi
  echo "Setting up NetAudit Pro for the first time..."
  "$PY" -m venv "$VENV"
fi
if ! cmp -s backend/requirements.txt "$MARKER"; then
  echo "Installing Python packages..."
  "$VENV/bin/python" -m pip install --disable-pip-version-check -q --upgrade pip
  if [ -d wheels ]; then
    "$VENV/bin/python" -m pip install --disable-pip-version-check --no-index --find-links wheels -r backend/requirements.txt
  else
    "$VENV/bin/python" -m pip install --disable-pip-version-check -r backend/requirements.txt
  fi
  cp backend/requirements.txt "$MARKER"
fi
exec "$VENV/bin/python" backend/run.py "$@"
