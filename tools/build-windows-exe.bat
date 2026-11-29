@echo off
rem Builds dist-exe\NetAuditPro.exe: one file that runs NetAudit Pro with no Python or Node installed.
rem Needs Python 3.10+ and internet access on the build computer (once). Run start.bat once first, or
rem this script creates the same environment.
setlocal
cd /d "%~dp0.."
if not exist "frontend\dist\index.html" (
  echo frontend\dist is missing. Use the release ZIP, which includes it, or build it with npm.cmd ci and npm.cmd run build.
  goto fail
)
if not exist "backend\.venv\Scripts\python.exe" (
  py -3 -m venv backend\.venv || python -m venv backend\.venv || goto fail
)
set "VPY=backend\.venv\Scripts\python.exe"
"%VPY%" -m pip install --disable-pip-version-check -r backend\requirements.txt "pyinstaller>=6.10,<7" || goto fail
"%VPY%" -m PyInstaller --noconfirm --clean --distpath dist-exe --workpath build tools\netaudit.spec || goto fail
echo.
echo Built dist-exe\NetAuditPro.exe. Copy that single file to any Windows 10/11 machine and double-click it.
echo Data is stored in %%LOCALAPPDATA%%\NetAudit Pro.
pause
exit /b 0
:fail
echo Build failed. Read the messages above.
pause
exit /b 1
