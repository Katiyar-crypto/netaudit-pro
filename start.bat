@echo off
rem NetAudit Pro: double-click to start. The first run sets up Python packages (a few minutes); later runs start at once.
rem Uses Command Prompt only, so PowerShell execution-policy restrictions do not apply.
setlocal EnableExtensions
cd /d "%~dp0"
title NetAudit Pro

rem Optional settings (sign-in, port, limits): copy netaudit-settings.example.bat to netaudit-settings.bat.
if exist "netaudit-settings.bat" call "netaudit-settings.bat"

set "VENV=backend\.venv"
set "VPY=%VENV%\Scripts\python.exe"
set "MARKER=%VENV%\netaudit-requirements.txt"

if exist "%VPY%" goto check_packages

echo Setting up NetAudit Pro for the first time...
set "PY="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1 && set "PY=python"
if not defined PY (
  echo.
  echo Python 3.10 or newer was not found.
  echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH",
  echo then double-click start.bat again.
  goto fail
)
%PY% -m venv "%VENV%" || goto fail

:check_packages
rem Reinstall packages only when requirements.txt has changed since the last setup.
fc /b "backend\requirements.txt" "%MARKER%" >nul 2>&1 && goto run
echo Installing Python packages...
"%VPY%" -m pip install --disable-pip-version-check --upgrade pip >nul 2>&1
if exist "wheels\" (
  echo Using the offline package folder "wheels".
  "%VPY%" -m pip install --disable-pip-version-check --no-index --find-links wheels -r backend\requirements.txt || goto fail
) else (
  "%VPY%" -m pip install --disable-pip-version-check -r backend\requirements.txt || goto pipfail
)
copy /y "backend\requirements.txt" "%MARKER%" >nul

:run
if not exist "frontend\dist\index.html" (
  echo.
  echo The dashboard build frontend\dist is missing. Use the release ZIP, which includes it,
  echo or build it once with Node.js:  cd frontend  then  npm.cmd ci  and  npm.cmd run build
  echo Starting the API only.
)
"%VPY%" backend\run.py %*
if errorlevel 1 goto fail
goto end

:pipfail
echo.
echo Package installation failed. If this computer has no internet access, run tools\download-wheels.bat
echo on a computer that does, copy the resulting "wheels" folder next to start.bat, and try again.
:fail
echo.
echo NetAudit Pro did not start. Read the messages above.
pause
exit /b 1
:end
endlocal
