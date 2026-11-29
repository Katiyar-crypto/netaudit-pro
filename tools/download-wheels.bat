@echo off
rem Run on a Windows computer WITH internet access, using the same Python version as the offline computer.
rem It creates a "wheels" folder next to start.bat. Copy the whole NetAudit Pro folder (including "wheels")
rem to the offline computer; start.bat then installs from it without internet.
setlocal
cd /d "%~dp0.."
set "PY=py -3"
%PY% -c "import sys" >nul 2>&1 || set "PY=python"
%PY% -c "import sys; print('Downloading packages for Python %%d.%%d' %% sys.version_info[:2])"
%PY% -m pip download --only-binary=:all: -d wheels -r backend\requirements.txt pip || goto fail
echo.
echo Done. The "wheels" folder is ready. It only works with the Python version shown above.
pause
exit /b 0
:fail
echo Download failed.
pause
exit /b 1
