# NetAudit Pro

NetAudit Pro is an offline security auditor for network device configurations. You give it configuration backups. It reports misconfigurations, weak credentials, risky firewall rules, CIS Benchmark results and known vulnerabilities for the software version it finds. Each finding comes with the evidence lines and a suggested fix.

It never connects to a device and never changes a configuration. Everything runs on your own machine, with no internet access needed after installation.

![Overview of an audit across eight sample devices](docs/screenshots/01-overview.png)

## Screenshots

These are taken from an audit of the sample configurations in `samples/` and the synthetic lab router in `backend/tests/fixtures/`. No real devices are shown.

| | |
|---|---|
| ![Findings list with evidence lines, recommended action and suggested commands](docs/screenshots/02-findings.png) | ![Vulnerabilities matched offline against a signed NVD/KEV bundle](docs/screenshots/03-vulnerabilities.png) |
| **Findings**: evidence with line numbers, why it matters, and suggested fix commands | **Vulnerabilities**: CVEs matched to the exact software version, ranked by exploit class (CISA and VulnCheck KEV, EPSS, attack modules, CVSS) |
| ![CIS Benchmark results for an IOS XE router](docs/screenshots/04-cis-benchmark.png) | ![Per-device fix scripts](docs/screenshots/05-remediation.png) |
| **CIS Benchmark**: a result and reason for every recommendation | **Remediation**: one reviewed fix script per device |
| ![Device inventory with risk scores](docs/screenshots/06-devices.png) | ![Upload screen for a new audit](docs/screenshots/07-new-audit.png) |
| **Devices**: inventory and risk across audits | **New audit**: drop configuration backups and run |
| ![Software end-of-life finding with upgrade targets](docs/screenshots/09-end-of-life.png) | |
| **End of life**: releases past vendor support, with the source and supported upgrade targets | |

## Supported platforms

| Platform | Checks | CIS Benchmark | Vulnerability matching |
|---|---|---|---|
| Cisco IOS / IOS XE | 87 | IOS XE 16.x, 17.x | exact build; IOS XE ranges and release trains |
| Cisco ASA | 31 | ASA 9.x | exact build; NVD ranges as potentially affected |
| Cisco NX-OS | 25 | NX-OS | exact release; NVD ranges as potentially affected |
| Juniper Junos | 22 | Juniper OS | exact release and ranges |
| Palo Alto PAN-OS | 22 | PAN-OS 10, 11 | exact release and ranges (needs `show system info`) |
| Fortinet FortiGate | 19 | FortiOS 7.0, 7.4 | exact release and ranges |
| Arista EOS | 15 | EOS | exact release and ranges |

Other platforms are recognised but not yet audited: IOS XR, F5 BIG-IP, Cumulus, FRR, Huawei VRP, Check Point, Linux iptables, Aruba, MikroTik and Nokia. They show up as "not yet audited" rather than as a clean result. [docs/COVERAGE.md](docs/COVERAGE.md) lists every platform, what it is checked for, and what is out of scope.

## What it does

- **Parses each configuration properly, not by keyword search.** IOS blocks, interfaces and lines are read in context, as are the FortiOS `config/edit/set` tree, Junos hierarchical and `set` formats, and PAN-OS XML and `set` formats. It accepts terminal session logs (PuTTY, SecureCRT) as they are, and audits only the configuration part of them.
- **Firewall rule-base analysis** for ASA, PAN-OS and FortiGate. Addresses and services are resolved through the device's own objects into ranges. The full anomaly taxonomy from the research literature is checked ([docs/RESEARCH.md](docs/RESEARCH.md)), which shows:
  - rules that never apply because one earlier rule, or several earlier rules together, cover them;
  - redundant rules, including rules made unnecessary by a later, broader rule;
  - rules that partly overlap with opposite actions, so rule order decides the outcome (correlation);
  - clear-text or administration services open to any source;
  - unused objects.
- **Cisco ACL analysis.** Each ACL entry is modelled exactly. Only ACLs bound to interfaces are treated as traffic filters, so route filters and management ACLs are never reported as opening services.
- **Credentials are checked without being revealed.** Type 7 passwords are decoded in memory to test their strength and to spot well-known defaults. Secrets are masked in all evidence, reports and exports.
- **CIS Benchmarks** for every audited platform except classic IOS. Each recommendation gets Pass, Fail, Not applicable or Manual review, with the lines it rests on.
- **DISA STIG** checks for Cisco IOS / IOS XE (NDM and RTR), plus import and export of STIG checklists.
- **Offline vulnerability intelligence.** A signed bundle is built from NVD, CISA KEV, FIRST EPSS, public exploit evidence and optionally Cisco openVuln, on a connected computer, then imported. CVEs are matched against the exact software version, and feature prerequisites are checked against the configuration.
- **Exploit-likelihood prioritisation.** Each matched CVE gets an exploit class from CISA and VulnCheck KEV, EPSS, Metasploit and Nuclei modules, and CVSS: Critical, High, Monitor or Defer. The method follows published vulnerability-management research. On the sample devices, 10 of 429 matches come out as "fix first".
- **Software end-of-life.** IOS XE, FortiOS and PAN-OS releases are checked against vendor lifecycle dates from endoflife.date. Each result names a supported release to upgrade to.
- **Workflow**: finding status, owner, notes, suppressions with expiry, re-test comparison, priority (P1–P4), device inventory and risk history.
- **Reports** in HTML, PDF, Excel and CSV, plus a fix-command script per device.
- **Optional sign-in** with Admin, Auditor, Reviewer and Viewer roles, organisations, TOTP two-factor and a tamper-evident activity log.

## Quick start

You need Python 3.10 or newer. Node.js is not needed to run it, because the built dashboard is included in `frontend/dist`.

**Windows**: install Python from python.org (tick *Add python.exe to PATH*), then:

```bat
git clone https://github.com/Katiyar-crypto/netaudit-pro.git
cd netaudit-pro
start.bat
```

**Linux / macOS**:

```sh
git clone https://github.com/Katiyar-crypto/netaudit-pro.git
cd netaudit-pro
./start.sh
```

The first start installs the Python packages, which takes a few minutes. NetAudit then opens at http://127.0.0.1:8000. Upload one or more configuration files and the audit runs immediately. There are samples for every platform in [`samples/`](samples).

For a computer with no internet access, run `tools\download-wheels.bat` on a connected machine with the same Python version, and copy the folder across. [docs/USER-GUIDE.md](docs/USER-GUIDE.md) covers offline installation, the single-file Windows executable, sign-in and roles, environment variables and the API.

### Get exact vulnerability results

Include the version output in the same file as the configuration. Without it, matching falls back to the release train and results are broader.

| Platform | Configuration | Add for exact versions |
|---|---|---|
| Cisco IOS / IOS XE, ASA, NX-OS, EOS | `show running-config` | `show version` (IOS: also `show inventory`) |
| Juniper Junos | `show configuration \| display set` | `show version` |
| Palo Alto PAN-OS | exported running-config XML | `show system info` |
| FortiGate | full backup | included in the backup header |

Then build a vulnerability bundle and import it under **Settings > Vulnerability intelligence**:

```sh
cd backend
python -m app.intel_builder keygen --out keys/
python -m app.intel_builder build --key keys/netaudit-intel-private.pem --out netaudit-intel.zip \
    --nvd-feed CVE-all.json.xz --kev-file known_exploited_vulnerabilities.json --epss-file epss_scores-current.csv.gz \
    --exploit-file cvss-bt.csv --eol
```

The NVD feed is the `CVE-all.json.xz` file from [fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds), and the KEV file comes from [cisagov/kev-data](https://github.com/cisagov/kev-data). The EPSS file is FIRST's daily `epss_scores-current.csv.gz` from epss.empiricalsecurity.com; it is optional, and any CSV with `cve` and `epss` columns also works. `--exploit-file` takes `cvss-bt.csv` from [t0sche/cvss-bt](https://github.com/t0sche/cvss-bt) (VulnCheck KEV, Exploit-DB, Metasploit, Nuclei, proofs of concept), and `--eol` adds end-of-life dates from [endoflife.date](https://endoflife.date). Both are optional. Keep the private key out of the repository.

## How it is tested

- **422 backend tests.** Every built-in check has a must-fire and a must-not-fire case. Further tests check that no secret appears in any report format, that line numbers are right, that CIS results are right, and that database migrations work. All test inputs are synthetic.
- **3,367 public configurations** from nine projects (Batfish, Arista AVD, Cisco CML labs, NAPALM, Containerlab and others) are run before each release, looking for crashes, secret leaks and wrong platform detection. See [docs/CORPUS.md](docs/CORPUS.md) and [`tools/public-corpus/`](tools/public-corpus).
- **Side-by-side with Titania Nipper** on the same public configurations: every Nipper finding was scored against NetAudit, and both tools' errors were checked against the configuration files. See [docs/NIPPER-COMPARISON.md](docs/NIPPER-COMPARISON.md).

Run the tests with:

```sh
cd backend
pip install -r requirements.txt pytest
python -m pytest -q
```

## Privacy and safety

- NetAudit is read-only and offline. It makes no outbound connections; the vulnerability bundle is built separately and imported.
- Raw configurations are not stored. Each audit keeps redacted snapshots, encrypted with AES-256-GCM, and these can be switched off per organisation.
- Passwords, keys and community strings are never shown, including in evidence, fix commands and exports.
- To share a configuration for troubleshooting, the sanitiser (`python -m app.sanitize --verify`) gives IPs, secrets, names and banners consistent fake values, and confirms that the sanitised file produces the same findings. Review its output before sharing anything.

## Limits

Findings are configuration-based triage signals, not proof of exploitability. A configuration file can't show runtime state (sessions, routes, hit counts), licences, or settings held in a management system such as FortiManager, Panorama or vManage. Vulnerability results are only as good as the version information in the file and the NVD data. Range-only matches on ASA and NX-OS are marked "potentially affected" and should be confirmed in Cisco's Software Checker. Validate findings against your own hardware, software release and network design before acting on them.

## Repository layout

```
backend/            FastAPI service, parsers, rule packs, CIS/STIG engines, vulnerability matching
  app/packs/        per-vendor checks (ASA, NX-OS, Junos, PAN-OS, EOS)
  app/rulebase/     firewall rule-base model (ASA, PAN-OS, FortiGate)
  app/cis/          CIS Benchmark checks (numbers and levels only)
  tests/            test suite and synthetic fixtures
frontend/           React + TypeScript dashboard (dist/ is the built copy served by the backend)
samples/            one example configuration per platform
docs/               user guide, coverage statement, research notes, corpus and comparison write-ups
tools/              Windows executable build, offline wheel download, public-corpus scripts
```

## Third-party content

- **CIS Benchmarks**: NetAudit ships only recommendation numbers and levels. Recommendation titles are read locally from your own copy of the benchmark PDF, which you can download free from CIS WorkBench. No CIS text is included.
- **DISA STIGs**: no STIG text is included. Import the STIGs you use from public.cyber.mil.
- **Nipper** is a product of Titania Ltd. NetAudit is not affiliated with Titania. The comparison uses NetAudit's own wording and no Nipper program data.

## Licence

NetAudit Pro is released under the [MIT Licence](LICENSE). The licence covers this repository's code and documentation. The data NetAudit works with keeps its own terms: CIS Benchmark PDFs you import, DISA STIGs, and the NVD, KEV, EPSS, exploit and end-of-life data used to build vulnerability bundles. The third-party content section above lists them.
