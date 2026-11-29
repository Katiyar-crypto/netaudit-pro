@echo off
rem Copy this file to netaudit-settings.bat (same folder as start.bat) and edit it.
rem start.bat loads it on every start. Keep netaudit-settings.bat private: it contains the token secret.

rem ---- Sign-in and roles (recommended when anyone other than you can reach this computer) ----
rem Generate a secret once with:   py -3 -c "import secrets; print(secrets.token_urlsafe(48))"
rem and paste it below. Keep it the same afterwards: changing it signs everyone out.
rem set "NETAUDIT_AUTH_ENABLED=true"
rem set "NETAUDIT_TOKEN_SECRET=paste-the-generated-secret-here"
rem First administrator: created on the first start only. Remove the password line after that.
rem set "NETAUDIT_ADMIN_USERNAME=admin"
rem set "NETAUDIT_ADMIN_PASSWORD=choose-a-unique-password-of-12-or-more-characters"

rem ---- Other options ----
rem set "NETAUDIT_PORT=8000"
rem set "NETAUDIT_DB_PATH=D:\NetAudit\netaudit.db"
rem set "NETAUDIT_EVIDENCE_DIR=D:\NetAudit\evidence"
