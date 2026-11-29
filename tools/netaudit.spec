# PyInstaller spec for a self-contained NetAudit Pro executable (no Python or Node needed on the target).
# Build with tools\build-windows-exe.bat on Windows. PyInstaller builds for the OS it runs on.
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
dashboard = ROOT / "frontend" / "dist"
if not (dashboard / "index.html").is_file():
    raise SystemExit("frontend/dist is missing: build the dashboard first (npm ci, npm run build).")

hidden = (collect_submodules("uvicorn") + collect_submodules("app") + ["multipart", "python_multipart"])
datas = [(str(dashboard), "dashboard")] + collect_data_files("reportlab") + collect_data_files("openpyxl")

a = Analysis([str(ROOT / "backend" / "run.py")], pathex=[str(ROOT / "backend")], hiddenimports=hidden, datas=datas,
             excludes=["pytest", "_pytest", "tkinter", "pypdf"], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, name="NetAuditPro", console=True, upx=False,
          icon=None, onefile=True)
