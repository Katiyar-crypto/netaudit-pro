# NetAudit Pro user guide

Installation, configuration and day-to-day use. For what each platform is checked for, see [COVERAGE.md](COVERAGE.md); for changes per release, see [CHANGELOG.md](../CHANGELOG.md).

## What to collect from each device
| Platform | Command or export | For exact vulnerability matching, also include |
|---|---|---|
| Cisco IOS / IOS XE | `show running-config` | `show version` (build), `show inventory` (serial) |
| Cisco ASA | `show running-config` | `show version` |
| Cisco NX-OS | `show running-config` | `show version` |
| Arista EOS | `show running-config` | `show version` |
| Juniper Junos | `show configuration \| display set` (or `show configuration`) | `show version` |
| Palo Alto PAN-OS | Device > Setup > Operations > Export named configuration (XML), or `show config running` | `show system info` (sw-version with hotfix) |
| FortiGate | System > Configuration > Backup (full) | included in the backup header |

Paste the extra command output into the same text file, before or after the configuration.

## Requirements
- Python 3.10 or newer (3.12 recommended)
- Node.js 20.19 or newer only to change the dashboard code (not needed to run the release)

## Installation on Windows

### Quick start
1. Install **Python 3.10 or newer** from https://www.python.org/downloads/ and tick **Add python.exe to PATH** in the installer.
2. Clone the repository (or extract the release ZIP) and double-click **`start.bat`**.

The first start installs the Python packages (needs internet, a few minutes). Every later start takes a few seconds. NetAudit Pro opens in your browser at http://127.0.0.1:8000 (or the next free port up to 8020). To stop it, close the black window or press Ctrl+C in it.

Node.js is **not** needed: the repository and the release ZIP include the built dashboard (`frontend\dist`), and one process serves both the dashboard and the API. `start.bat` runs in Command Prompt, so PowerShell's "running scripts is disabled" policy does not affect it.

Options: `start.bat --port 9000` uses a specific port; `start.bat --no-browser` does not open a browser.

**Keeping your data when upgrading.** Audits, inventory, users and evidence are stored in `backend\data`. Copy that folder from the old version's folder into the new one before the first start.

### Computers without internet access
On a Windows computer **with** internet and the **same Python version** as the offline computer, run `tools\download-wheels.bat`. It creates a `wheels` folder next to `start.bat`. Copy the whole NetAudit Pro folder, including `wheels`, to the offline computer and double-click `start.bat`; it installs from that folder.

### Optional: single-file executable
`tools\build-windows-exe.bat` builds `dist-exe\NetAuditPro.exe` (about 65 MB) with PyInstaller. Copy that one file to any Windows 10 or 11 machine and double-click it: no Python or Node needed there. The executable keeps its data in `%LOCALAPPDATA%\NetAudit Pro`. Build it on Windows; PyInstaller only builds for the system it runs on.

### Developer setup (two processes, live reload)
Only needed to change the dashboard code. Backend in one Command Prompt:
```bat
cd netaudit-pro\backend
py -3 -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
python -m pytest -q
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Dashboard in a second Command Prompt (Node.js 20.19 or newer):
```bat
cd netaudit-pro\frontend
npm.cmd ci
npm.cmd run dev
```
Open http://localhost:5173; the development server proxies `/api` to port 8000. Run `npm.cmd run build` to refresh `frontend\dist`, which `start.bat` then serves. In PowerShell, use `npm.cmd` instead of `npm`, or allow scripts once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

## Using the dashboard
- **Overview**: the rating, the posture strip (one mark per open finding, most severe first; select a mark to open it), headline numbers, the most significant issues, open findings by domain, the project's risk trend, devices and evidence attachments. Charts and numbers are links into the filtered Findings view.
- **New audit**: drop backups, pick the project and audit profile, run. You land on the Overview of the new audit.
- **Findings**: list on the left, details on the right. Filter by severity, status, device and domain, or search titles, rule IDs, interfaces and evidence. Use the arrow keys (or `j`/`k`) to move through the list. Tick several findings to change their status in one step. The detail pane shows what was found, why it matters, the configuration evidence, the recommended action, the remediation workflow and framework references. Every view has its own URL, so a filtered list or a single finding can be bookmarked or sent to a colleague.
- **Coverage and compliance**: control status by domain, the per-device control register (defaults to controls that failed or need manual review), baseline profiles and framework mapping.
- **Devices**: every audited device with owner, location, criticality and its risk history across audits.
- **Audit history**: audits per project, project and organisation management.
- **Compare configurations**: line changes and new or resolved findings between two backups of a device.
- **Audit profiles**: duplicate a built-in profile, then enable or disable checks, override severities and add literal checks. Changes are saved together with **Save profile**.
- **Vulnerabilities**: advisories matched against the software versions found, with status, why it matched, prerequisites, fixed versions and workflow. "Match with the active bundle" re-runs matching on an existing audit.
- **Remediation**: per-device fix scripts, re-test comparison with an earlier audit, suppression rules.
- **Coverage and compliance > What was checked**: the result of every check per device. **> DISA STIG**: import, bind, review and export checklists.
- **Settings**: theme; password and two-factor sign-in; users, roles and organization membership (Admin); organization settings; vulnerability-intelligence keys and bundles; backup and activity-log verification; activity log.

## Vulnerability intelligence (offline bundles)
On a computer **with** internet access, from the `backend` folder (with the virtual environment active):
```bat
python -m app.intel_builder keygen --out keys
python -m app.intel_builder build --key keys\netaudit-intel-private.pem --out netaudit-intel.zip ^
    --nvd-cpe cpe:2.3:o:cisco:ios_xe --nvd-cpe cpe:2.3:o:cisco:ios --nvd-cpe cpe:2.3:o:fortinet:fortios --kev
```
- Add `--nvd-api-key <key>` for faster downloads (NVD allows 5 requests per 30 seconds without a key, 50 with one).
- Cisco advisories from the Software Checker: register an API client for the Cisco PSIRT openVuln API, list your exact versions in a text file (`ios-xe 17.6.6a`, one per line) and add `--cisco-client-id ... --cisco-client-secret ... --cisco-versions versions.txt`.
- You can also sign a hand-curated file: `python -m app.intel_builder sign --key ... --records curated.jsonl --out bundle.zip`.

**No access to nvd.nist.gov or cisa.gov?** Both feeds are mirrored on GitHub. Download the daily NVD mirror from Fraunhofer FKIE (one file, about 115 MB) and the CISA KEV catalog, then build offline:
```bat
curl -LO https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz
curl -LO https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
python -m app.intel_builder build --key keys\netaudit-intel-private.pem --out netaudit-intel.zip ^
    --nvd-feed CVE-all.json.xz --kev-file known_exploited_vulnerabilities.json
```
The feed carries NVD's analysis and the vendor's own affected-version lists (which also cover CVEs NVD has not analysed yet). Records cover IOS, IOS XE, ASA, NX-OS, FortiOS, Junos, PAN-OS and EOS (`--family` to limit). How versions are matched:
- **IOS XE, FortiOS, Junos, PAN-OS and EOS**: exact versions and version ranges (IOS XE orders as 17.6 < 17.6.6 < 17.6.6a < 17.6.7; Junos as 21.4 < 21.4R3 < 21.4R3-S5 < 21.4R4; PAN-OS hotfixes as 10.2.4 < 10.2.4-h4 < 10.2.5). ASA versions are matched in either notation (9.16(4)19 = 9.16.4.19).
- **PAN-OS** needs the hotfix level, which the configuration XML does not record: add the `show system info` output to the file.
- **Classic IOS**: exact versions only, because its trains cannot be ordered.
- **ASA and NX-OS**: exact versions first. NVD ranges and whole-train listings are also matched, but only as "potentially affected", with a note to confirm the release in Cisco's Software Checker. NX-OS versions are read in either form (`9.2(3)` or `9.2.3`).
- **IOS XE release train only** (`version 17.3` with no `show version`): matched against every build of the train as "potentially affected". Add `show version` for exact results.
- **Feature prerequisites** are taken from the advisory's opening sentence ("A vulnerability in the SNMP subsystem …") for the features NetAudit can evaluate (web UI, SNMP, IKEv1, IKEv2, SSH, BGP, OSPF, SSL-VPN, PAN-OS GlobalProtect, Junos J-Web), each checked in the device's own syntax (for example the ASA web server is `http server enable` or WebVPN). A vulnerability whose feature is not configured is listed as Not affected, with the reason.
- **Not covered**: advisories that NVD records without any affected version (common for older Cisco CVEs). Only the Cisco openVuln source above gives exact affected builds for those.

In NetAudit: Settings > Vulnerability intelligence > paste the contents of `keys\netaudit-intel-public.txt` as a trusted key, then import the ZIP. New audits use the active bundle; for existing audits use "Match with the active bundle". Keep the private key off the analysis machine.

The builder was tested with recorded API responses; run it once on your connected machine and check the record counts it prints before relying on a bundle.

## Measuring NetAudit against Nipper (validation kit)
Two tools in `backend` help you build evidence of accuracy. Run them from the `backend` folder with the virtual environment active (`.venv\Scripts\activate.bat`).

**1. Sanitise configurations before sharing them**
```bat
python -m app.sanitize C:\configs\*.txt --out C:\configs\sanitised --key-file C:\configs\sanitise.key --verify
```
- IP addresses are pseudonymised **prefix-preservingly** (same subnet stays the same subnet; private stays private), so ACL and routing analysis behave the same.
- Secrets are replaced by synthetic values of the same length and character mix (type 7 re-encoded, hashes keep their format), so strength checks behave the same.
- Hostnames, users, domains, descriptions, banners, SNMP location/contact, serials, e-mail addresses and certificate dumps are replaced.
- Use the same key file for all devices of one network so names stay consistent across files. Keep the key file private.
- `--verify` runs NetAudit on the original and the sanitised file and prints `findings identical` or the differences.
- Review the output before sharing; sanitisation is pattern-based.

**2. Compare with a Nipper report of the same device**
```bat
python -m app.nipper_compare --nipper nipper-report.html --config device.txt --out comparison ^
    [--bundle netaudit-intel.zip --trusted-key keys\netaudit-intel-public.txt] [--stig the-stig-nipper-used.zip]
```
It writes `comparison.md` and `comparison.csv`:
- **Best-practice items**, mapped Nipper ID to NetAudit check, each marked matched, Nipper only (with the known reason where reviewed), not reported by design, or no mapping yet.
- **NetAudit checks that fired with no Nipper counterpart.**
- **NVD CVEs and Cisco PSIRT advisories**: both, Nipper only and NetAudit only, when you give a bundle. Every item only Nipper reports gets a reason: the exact build is not affected (Nipper matches the release train), the required feature is not configured, or NVD lists no affected version.
- **STIG status per V-ID** with NetAudit's reason, when you give the STIG benchmark (`--stig`) or a NetAudit checklist CSV (`--stig-csv`).

## CIS Benchmarks
1. Coverage and compliance > CIS Benchmark shows the result for each device in the open audit. The benchmark is chosen from the platform and release found in the configuration (IOS XE 16 → the 16.x benchmark, PAN-OS 10 → the Palo Alto 10 benchmark, FortiOS below 7.4 → the 7.0.x benchmark; an unknown release gets the newest benchmark).
2. To show titles, download the benchmark PDF for the exact version listed in the tab (CIS WorkBench, free registration) and choose **Import CIS Benchmark PDF**. A different release is refused with the version it found. Titles are stored in the NetAudit database and apply to every audit, old and new.
3. The score is passed ÷ (passed + failed). Manual review and Not applicable are left out, so check the manual-review count alongside the score.
4. Results are NetAudit's own checks against the benchmark's audit procedures, not a CIS-certified assessment. Some settings are not visible in a configuration backup (SNMPv3 users, RSA key sizes, firmware currency); those return Manual review with the command to run. [docs/COVERAGE.md](COVERAGE.md) lists how many recommendations each benchmark can decide from the configuration.

CIS Benchmarks are published by the Center for Internet Security under CC BY-NC-SA 4.0. Using them inside a product you sell requires CIS SecureSuite membership; internal use is covered by the licence.

## Robustness corpus
The public corpus NetAudit is tested against, and how to rebuild it, is described in [docs/CORPUS.md](CORPUS.md).

`python -m app.corpus <directory> [--out run.json]` runs every file in a directory through the full assessment and reports crashes, rule errors, CIS checks that could not complete, possible secret leaks and how each file was identified. It needs no expected results, so any collection of configurations works. For example, Batfish's test configurations:

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/batfish/batfish.git
cd batfish && git sparse-checkout set --no-cone 'projects/batfish/src/test/resources/org/batfish/grammar/**' 'tests/parsing-tests/**' 'networks/**'
cd ../netaudit-pro/backend && python -m app.corpus ../../batfish --out batfish-run.json
```

Run it on your own configuration archive before relying on NetAudit for a new platform or software release. Files from platforms NetAudit does not audit are listed as recognised (IOS XR, F5, Huawei and others) or unrecognised; they are never audited with another platform's checks.

## DISA STIG checklists
1. Get the STIG for your platform. Either the DISA ZIP from public.cyber.mil (for example the Cisco IOS XE Router NDM STIG), or a SCAP 1.2–1.4 benchmark such as the NIWC Atlantic SCC content at github.com/niwc-atlantic/scap-content-library (`Current/U_Cisco_IOS-XE_Router_NDM_..._Benchmark-enhanced...-signed.zip`). The NIWC "enhanced" benchmarks contain every rule of the DISA STIG with its check and fix text.
2. Coverage and compliance > DISA STIG > Import STIG.
3. Cisco IOS / IOS XE rules are evaluated by NetAudit's **built-in STIG checks** (`backend/app/stig_checks.py`), which follow DISA's check text for each STIG ID. They cover all 42 NDM rules (the same CISC-ND IDs are used by the IOS XE Router, IOS XE Switch, IOS Router and IOS Switch NDM STIGs) and 15 of the 97 RTR rules; the other RTR rules depend on the router's role (perimeter, PE, MPLS, multicast) and stay with the reviewer. Where only a person can decide (whether a VTY ACL contains only the management network, which interfaces are external, banner wording, release support), the check returns Not Reviewed with the evidence it found. Audits created before v2.0.3 must be re-run to get built-in results.
4. You can still bind NetAudit checks to any rule (bindings override the built-in check and carry over to the next STIG release by STIG ID), and reviewers record results for the rest with a justification. A reviewer's result always wins.
5. Export the checklist as CSV, or per device as a STIG Viewer checklist (`.ckl`).


## Enable sign-in and roles (optional)
Recommended whenever anyone other than you can reach the computer. With `start.bat`: copy `netaudit-settings.example.bat` to `netaudit-settings.bat`, remove `rem` from the sign-in lines, paste a generated secret and choose the first administrator's password, then start again. `start.bat` loads that file on every start; keep it private.

When running uvicorn yourself (PowerShell):
```powershell
$env:NETAUDIT_AUTH_ENABLED   = "true"
$env:NETAUDIT_TOKEN_SECRET   = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:NETAUDIT_ADMIN_USERNAME = "admin"
$env:NETAUDIT_ADMIN_PASSWORD = "<unique password, 12+ characters>"
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
The first administrator is created at start-up only when both bootstrap variables are set. After the account exists, remove `NETAUDIT_ADMIN_PASSWORD`. Keep the token secret stable: changing it signs everyone out. Further users are managed in **Settings**.

**The API refuses to start** if authentication is enabled and the token secret is missing or shorter than 32 characters. This is deliberate, because otherwise tokens could be forged.

## Installation on Linux / macOS
```bash
./start.sh            # first run sets up backend/.venv; later runs start at once
./start.sh --port 9000 --no-browser
```
For development, follow the developer setup above with `source .venv/bin/activate` and `npm ci` / `npm run dev`.

## Configuration (environment variables)
| Variable | Default | Purpose |
|---|---|---|
| `NETAUDIT_DB_PATH` | `backend/data/netaudit.db` | SQLite database location |
| `NETAUDIT_EVIDENCE_DIR` | `backend/data/evidence` | Evidence attachment store |
| `NETAUDIT_AUTH_ENABLED` | `false` | Enable sign-in and role-based access control |
| `NETAUDIT_TOKEN_SECRET` | (none) | HMAC signing key, at least 32 characters; required when auth is enabled |
| `NETAUDIT_TOKEN_TTL` | `28800` | Session lifetime in seconds |
| `NETAUDIT_LOGIN_MAX_FAILURES` | `5` | Failed sign-ins per username before a temporary lockout |
| `NETAUDIT_LOGIN_LOCKOUT_SECONDS` | `900` | Lockout duration |
| `NETAUDIT_MAX_FILE_BYTES` | `5242880` | Per-configuration upload limit |
| `NETAUDIT_MAX_FILES` | `30` | Files per audit |
| `NETAUDIT_MAX_REQUEST_BYTES` | `104857600` | Whole-request size limit |
| `NETAUDIT_CORS_ORIGINS` | `http://localhost:5173` | Comma-separated allowed browser origins (only relevant for the development server) |
| `NETAUDIT_PORT` | first free from 8000 | Port used by `start.bat` / `run.py` |
| `NETAUDIT_HOST` | `127.0.0.1` | Address used by `start.bat` / `run.py`; exposing it to other machines requires sign-in |
| `NETAUDIT_STATIC_DIR` | `frontend/dist` | Built dashboard served by the API |
| `NETAUDIT_DATA_KEY` | (key file) | Base64 32-byte key for encrypted snapshots; otherwise `netaudit.key` next to the database |
| `NETAUDIT_KEY_FILE` | `<db folder>/netaudit.key` | Location of the data key file |

## Roles
| Capability | Admin | Auditor | Reviewer | Viewer |
|---|:-:|:-:|:-:|:-:|
| Read audits, reports, inventory, coverage | ✓ | ✓ | ✓ | ✓ |
| Run audits, compare configurations, attach evidence, edit inventory metadata, create projects | ✓ | ✓ | | |
| Update finding workflow | ✓ | ✓ | ✓ | |
| Read activity log | ✓ | | ✓ | |
| Manage users, profiles, organizations | ✓ | | | |
| Change own password | ✓ | ✓ | ✓ | ✓ |

Every API route declares its role requirement explicitly. An automated test fails the build if a route is added without one.

## API overview
- `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/change-password`
- `POST/GET /api/users`, `PATCH /api/users/{username}`, `POST /api/users/{username}/reset-password`, `POST /api/users/{username}/revoke-sessions`, `GET /api/activity`
- `POST /api/audits` (multipart `files`, optional `profile_id`, `project_id`), `GET /api/audits`, `GET /api/audits/{id}`
- `PATCH /api/audits/{id}/findings/{finding_id}`: workflow update for one finding. The v1.5 route `/findings/{filename}/{rule_id}` still works but returns `409` when a rule has more than one instance.
- `GET /api/audits/{id}/csv|xlsx|pdf|report`, `GET /api/audits/{id}/coverage`, `GET /api/coverage/catalog`
- `POST/GET /api/audits/{id}/evidence`, `GET /api/evidence/{evidence_id}/download`
- `GET /api/inventory`, `GET /api/inventory/{key}/history|trend`, `PATCH /api/inventory/{key}`
- `GET/POST /api/profiles`, `PUT/DELETE /api/profiles/{id}`, `GET /api/benchmarks`
- `GET/POST /api/organizations`, `GET/POST /api/projects`, `GET /api/executive/summary`
- `POST /api/compare` (multipart `baseline`, `current`)
- 2.0: `GET /api/audits/{id}/remediation/{file}` (fix script), `GET /api/audits/{id}/source/{file}?start=&end=` (redacted snapshot), `GET /api/audits/{id}/delta?baseline=` and `/delta.csv` (re-test), `GET/POST /api/suppressions`, `POST /api/suppressions/{id}/approve`, `DELETE /api/suppressions/{id}`
- 2.0: `GET/POST/DELETE /api/intel/keys`, `GET/POST /api/intel/bundles`, `PUT /api/intel/active`, `POST /api/audits/{id}/vulnerabilities/rematch`, `PATCH /api/audits/{id}/vulnerabilities/{match_id}`
- 2.2: `GET /api/cis`, `POST /api/cis/import` (benchmark PDF), `DELETE /api/cis/{key}/titles`, `GET /api/audits/{id}/cis` and `/cis.csv`
- 2.0: `GET/POST /api/stig`, `DELETE /api/stig/{id}`, `GET /api/stig/{id}/controls`, `PUT /api/stig/{id}/controls/{rule}/bindings`, `GET /api/audits/{id}/stig/{bench}` and `/export.csv`, `PUT/DELETE /api/audits/{id}/stig/{bench}/reviews`
- 2.0: `GET /api/auth/mfa`, `POST /api/auth/mfa/setup|enable|disable`, `POST /api/users/{u}/mfa/reset`, `GET /api/activity/verify`, `GET/PUT /api/organizations/{id}/settings`, `GET /api/admin/backup`, `GET /api/rules`

## Project structure
```text
netaudit-pro/
├── CHANGELOG.md
├── backend/
│   ├── app/
│   │   ├── main.py            API routes, authentication middleware, per-route RBAC
│   │   ├── auth.py            password hashing, tokens, login throttling, role dependencies
│   │   ├── parser.py          platform detection, IOS block model, FortiOS tree parser
│   │   ├── rules.py           Cisco base/ACL/routing rules, FortiGate rules, dispatch
│   │   ├── cisco_extended.py  Cisco IOS/IOS XE hardening rules (CISCO-022…057)
│   │   ├── redaction.py       credential redaction for evidence, reports and diffs
│   │   ├── findings.py        finding IDs and re-scoring
│   │   ├── coverage.py        vendor-specific control catalogs
│   │   ├── compliance.py      framework crosswalks and risk scoring
│   │   ├── benchmarks.py, profiles.py, comparison.py, reporting.py, database.py, models.py
│   │   ├── report_model.py    shared report structure (ordering, narrative, top issues, coverage)
│   │   ├── report_html.py     offline single-file HTML report
│   │   ├── report_pdf.py      paginated PDF report (reportlab)
│   │   ├── assessment.py      2.0: isolated rule families, per-rule outcomes, evidence line numbers, fingerprints, priority
│   │   ├── remediation.py     2.0: fix-command templates and per-device scripts
│   │   ├── intel.py           2.0: signed bundles, version grammars, conservative vulnerability matching
│   │   ├── intel_builder.py   2.0: builds bundles from NVD, CISA KEV and Cisco openVuln (run on a connected machine)
│   │   ├── stig.py            2.0: DISA STIG XCCDF import and checklist evaluation
│   │   ├── mfa.py, snapshots.py, scope.py, audit_service.py, api_v2.py, db_v2.py   2.0 services, routes and migrations
│   ├── run.py                 single-process launcher used by start.bat / start.sh
│   ├── tests/                 parser, rule, API/RBAC, accuracy, redaction, isolation, 2.0 feature and upgrade tests
│   └── requirements.txt
├── frontend/                  React + TypeScript + Vite dashboard (pinned dependencies)
│   └── src/                   App.tsx shell, store.tsx state and routing, api.ts, views/, components/
└── samples/
```

## Security notes
- Raw configurations are never stored. By default a **redacted** copy (every line passed through the redactor, line numbers preserved) is stored encrypted with AES-256-GCM so the source viewer and re-matching work. Set an organization's snapshot policy to "evidence only" to store nothing but evidence lines.
- The data key is `netaudit.key` next to the database (created on first use with owner-only permissions) or `NETAUDIT_DATA_KEY`. **Back it up separately**: without it snapshots cannot be read. Backups never include it.
- Evidence lines in findings, reports and comparison diffs are redacted for common Cisco and FortiOS credential syntaxes. Redaction is pattern-based and best effort, so do not treat a report as sanitised for public release.
- CSV and Excel exports neutralise spreadsheet formulas.
- Reversible type 7 secrets are decoded in memory only, to measure key strength. A decoded value is never stored, logged or written to a finding or report (enforced by tests that scan all four report formats).
- Evidence attachments are type-checked by content (magic bytes), served with `nosniff`, and integrity-checked against their stored SHA-256 on download.
- The dashboard makes no external network requests (no CDN fonts or scripts).
- Organization isolation (2.0): users other than administrators only see organizations they are members of; out-of-scope audits, projects, evidence, devices, suppressions and activity answer 404. Administrators see every organization. Isolation is enforced in the API and tested for every data route; it is not a separate database per customer.
- Two-factor secrets are encrypted at rest (key derived from `NETAUDIT_TOKEN_SECRET`); recovery codes are stored as hashes and work once; a code cannot be replayed.
- The activity log is hash-chained and the database rejects updates and deletes of logged events. Settings > Backup and integrity verifies the chain.
- Vulnerability bundles are accepted only when the Ed25519 signature matches a trusted key and every file matches its hash; NetAudit never contacts the internet itself. STIG XCCDF files are parsed with entity and DTD expansion disabled.
- Protect `backend/data` (database and evidence) with file-system permissions and backups.

## Assessment limitations
Findings are configuration-based triage signals, not proof of exploitability. Results must be validated against the exact hardware, software release and network design. Checks for ASA, NX-OS, Junos, PAN-OS and EOS (v2.1) are newer than the Cisco IOS and FortiGate checks and have been validated on test configurations, not yet against other tools on real devices; see docs/COVERAGE.md for what each platform covers. The sanitiser recognises Cisco and FortiOS secret syntax; review sanitised Junos and PAN-OS files carefully before sharing. Vulnerability matches are only as current and complete as the imported bundle, and need the exact software version in the configuration (a `version 17.6` line alone is not enough; the boot image or `show version` output gives the build). Most advisories have no machine-readable feature prerequisites, so they are reported as "version affected, feature use not verified". STIG results are automated only for STIG rules you bind to NetAudit checks. Suggested commands are not validated on devices. Framework references are indicative crosswalks, not compliance claims.

---
