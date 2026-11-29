# Changelog

## v2.6.0: Open data, exploit evidence and software end-of-life

- **Public exploit evidence per CVE** comes from the MIT-licensed t0sche/cvss-bt data set: VulnCheck KEV, Exploit-DB, Metasploit, Nuclei and proofs of concept on GitHub. Add it with `intel_builder build --exploit-file cvss-bt.csv`.
  - "Known exploited" now means CISA KEV or VulnCheck KEV.
  - A Metasploit module or a Nuclei template counts as likely exploitation, alongside EPSS.
  - Proofs of concept are shown but do not change the class.
  - The dashboard marks CVEs with a ready-made attack module, and a filter shows only those. Excel, HTML and PDF outputs list the evidence.
- **Software end-of-life checks** use endoflife.date data (MIT) for IOS XE, FortiOS and PAN-OS. Add the dates with `--eol` (download) or `--eol-dir`; they are signed into the bundle manifest.
  - GEN-004 (High): the release is past the end of security support.
  - GEN-005 (Low): maintenance has ended, or security support ends within six months.
  - Each finding names the source (a Cisco bulletin, the vendor lifecycle page, or a projection) and suggests supported releases, LTS first.
  - The findings keep their workflow status when vulnerabilities are matched again, and are removed when the active bundle has no lifecycle data.
  - Matching again from the dashboard now also recomputes risk scores.
- **Bundle import validation** now keeps the lifecycle section of the manifest.
- **Content pack 2026-11-29 r2**: NVD, KEV, EPSS, exploit evidence (122 VulnCheck KEV, 143 with a public exploit, 47 with an attack module) and lifecycle dates for 54 releases.
- **Tests**: `tests/test_v260_open_data.py` (21 tests, all inputs synthetic). 434 backend tests pass.


## v2.5.0: Methods from published research

The method sources, limits and deliberate departures are written up in `docs/RESEARCH.md`.

- **Firewall rule-base anomalies** (Al-Shaer and Hamed's taxonomy) for ASA, PAN-OS and FortiGate:
  - **Shadowing or redundancy by a combination of earlier rules**: several earlier rules that together match everything a later rule matches. Reported under the existing shadowed and redundant checks (ASA-024/025, PANOS-019/020, FGT-014/015).
  - **Redundancy to a later, broader rule** with the same action, when no rule between them handles the traffic differently. The evidence notes that removing the rule moves its traffic to the later rule's logging and inspection settings.
  - **Correlation**: rules that partly overlap with opposite actions, so rule order decides the overlap. New Low checks ASA-032, PANOS-023 and FGT-020.
  - **Generalizations** are counted in the rule-base summary, not reported. A narrow exception above a broad rule is normal practice.
  - **Exclusions**: a final catch-all rule takes part in none of the new anomaly types, and unresolved object names never produce a correlation.
  - **Scan limit**: the pairwise scan covers up to 2,500 rules per rule base and takes about 1 second on a dense, fully overlapping one.
- **Vulnerability prioritisation by exploit likelihood**, from EPSS (Jacobs et al.) and "Vulnerability Management Chaining" (arXiv 2506.01220):
  - **Builder**: `intel_builder build --epss-file <file>` (or `--epss` to download) adds each CVE's EPSS probability and percentile to the bundle. It accepts the official FIRST file or a CSV mirror.
  - **Exploit class** for every relevant match: Critical (KEV and CVSS ≥ 7.0), High (EPSS ≥ 0.088 and CVSS ≥ 7.0), Monitor or Defer. Critical and High set a floor of P1 and P2 on the priority, and EPSS at or above the threshold raises the priority score.
  - **Dashboard**: EPSS and the class appear on each match. Matches sort by class, KEV, EPSS, then CVSS, and a "fix first" filter shows Critical and High. Excel, HTML and PDF outputs include EPSS and the class.
  - **Bundles without EPSS** still work: the class then uses KEV only, and the dashboard says so.
- **Content pack 2026-11-29**: NVD feed of 29 November, KEV catalog 2026.11.27, and EPSS scores for all 3,149 records.
- **Tests**: `tests/test_v250_research.py` (24 tests, all inputs synthetic). 413 backend tests pass. Both public corpora run with 0 errors and 0 leaks. Only two corpus files change, and both were checked by hand.


## v2.4.1: Fixes found while preparing the public repository

- CISCO-013 no longer reports an ACL as unused when a BGP neighbour uses it (`neighbor <ip> distribute-list <acl> in|out`). Two Batfish corpus configurations lose this false positive.
- ACL coverage evidence names numbered-ACL entries by position (`entry 2 deny is covered by entry 1 permit`). Numbered ACLs have no sequence numbers, so the evidence used to read `seq  deny`.
- A file that ends with a newline no longer gets a phantom empty last line in the parser or in the stored source view.
- New synthetic regression router `tests/fixtures/lab_edge_iosxe176.txt` and `tests/test_lab_router.py`: a PuTTY session log of a fictional IOS XE 17.6 edge router. The general report, CIS, sanitiser and snapshot tests use it now. The v1.7.1 upgrade fixture database holds only synthetic data.

## v2.4.0: Corrections from a side-by-side run with Nipper

NetAudit and Nipper were run on the same configurations: an ASA, a FortiGate, two NX-OS switches and two IOS XE 17.3 routers. Every Nipper finding was checked against the configuration and scored as matched, a Nipper error, or deliberately not adopted. Before release, every NetAudit gap was fixed. The method, results and Nipper's confirmed errors are in `docs/NIPPER-COMPARISON.md`. Of 165 device findings in Nipper's security report: 110 are matched, 12 are Nipper errors and 43 are not adopted, each with a reason.

- **16 new checks.**
  - **Cisco IOS / IOS XE**:
    - CISCO-085: configuration change logging.
    - CISCO-086: TCP keepalives in and out.
    - CISCO-087 (Critical): a well-known default password in clear text or type 7. Type 7 is decoded locally, and the password is never shown or stored in a finding.
  - **Cisco NX-OS**:
    - NXOS-020: a user with no password and no SSH key.
    - NXOS-021: MD5-crypt hashes.
    - NXOS-022: CDP enabled.
    - NXOS-023: a trunk without an allowed-VLAN list. vPC peer-links and members are excluded.
    - NXOS-024: an access or edge port without BPDU guard.
    - NXOS-025: IP source routing not disabled.
  - **Cisco ASA**:
    - ASA-028: no console timeout.
    - ASA-029: proxy ARP on security-level 0 interfaces.
    - ASA-030: scanning-threat detection off.
    - ASA-031: an interface access rule to any destination.
  - **FortiGate**:
    - FGT-017: password policy disabled.
    - FGT-018: no pre-login banner.
    - FGT-019: admin lockout weaker than 3 attempts or 15 minutes.
- **ASA-004** now also reports `ssh version 1 2`, which allows both versions.
- **Unindented IOS configurations** (some CML and lab exports) are re-indented before auditing. Before, interface and line settings in such files were read as global commands, so interface checks and many CIS IOS XE recommendations gave wrong results. Line numbers are unchanged. Re-indentation triggers only when most first-level children are unindented; none of the 387 IOS files in the public corpus triggers it.
- **CIS ASA 1.6.2**: an absent `ssh version 2` passes on ASA 9.12 and later, which support only SSH version 2.
- **CIS IOS XE 2.3.1.x and 2.4.3**: not applicable when no NTP server is configured. The missing server is reported once, by 2.3.2.
- **Vulnerability matching**:
  - NX-OS image-form versions (`9.2.3`) are normalised to `9.2(3)`.
  - ASA interim builds and NX-OS releases now order correctly.
  - NVD ranges are kept for ASA and NX-OS, accepted on import, and reported as "potentially affected" with a note to confirm in Cisco's Software Checker.
  - An IOS XE configuration that states only the release train (`version 17.3`) is matched against every build of the train, as "potentially affected". Before, it got no matches.
  - CPE-escaped range bounds are unescaped.
  - CVEs NVD lists under `nexus_<model>_firmware` are mapped to NX-OS.
  - Classic IOS bundles still refuse ranges.
- **Content pack 2026-11-28**: a vulnerability bundle rebuilt with the corrected builder.
- Tests: `tests/test_v240_nipper_comparison.py` (23 tests, all inputs synthetic). It includes an end-to-end check that builds a bundle from NVD-style records, signs it, imports it and matches it. Both public corpora: 0 crashes, 0 errors, 0 leaks, no detection changes. Coverage: 221 checks across 7 platforms.

## v2.3.1 — Tested against 3,367 public configurations

NetAudit now runs before each release against configurations from nine public projects: Batfish, Arista AVD, Cisco CML community labs, Fortinet's FortiGate Terraform deployments, NAPALM, hier_config, Containerlab, ciscoconfparse and Palo Alto Iron Skillet. See `docs/CORPUS.md` for sources, licences and results, and `tools/public-corpus/` to fetch and rerun them. Correct platform detection on files with a stated platform went from 52% to 98%.

- **Arista EOS without banner comments** (AVD output, headers stripped) was audited as Cisco IOS: 725 of 892 AVD configurations. EOS is now also detected from its syntax (`vrf instance`, `management api http-commands`, `service routing protocols model`, `Port-Channel`, `no aaa root`, three-space indentation). Two independent signals are needed. Signals are case-sensitive, and an NX-OS `feature` line rules EOS out.
- **Cisco IOS XR without banner** is detected from `ipv4 address`, four-part interface names, `MgmtEth`/`Bundle-Ether`, `line template`, `telnet vrf`, `domain name`, `router static` and similar, again two signals. It is reported as recognised but not audited, instead of getting IOS findings.
- **Junos**: hierarchical configurations starting with `interfaces {` or `policy-options {` (no `system` block), and `set`/`delete` change sets without `set system host-name`, are now recognised.
- **Nokia SR Linux and SR OS** are recognised (not audited).
- **PAN-OS names with spaces** are handled in the zone-protection (PANOS-017), management-profile, syslog and CIS checks (profile groups, management and authentication profiles, syslog and SNMP trap profiles, password profiles, zone protection, decryption rules). Previously `"Untrust Zone"` was cut at the space.
- **CIS PAN-OS 8.1** now requires an enabled `ssl-forward-proxy` decryption rule with action `decrypt`. A disabled or `no-decrypt` rule no longer passes.
- **EOS-007**: `ntp authenticate servers` counts as NTP authentication enabled.
- **Redaction**: finding titles are no longer passed through the redactor. Descriptions are redacted inside quoted configuration fragments only. NetAudit's own explanations ("No enable secret found", "No minimum password length is configured") are no longer masked, while real values (`enable password found1x`) still are.
- **Performance**: interface checks no longer scan every interface for subinterfaces (quadratic). IOS ACL coverage rejects most pairs on address intervals first. The 39,000-line ciscoconfparse sample: 3.7 s to 2.0 s. Finding counts on all 1,678 Batfish files are identical before and after.
- Tests: `tests/test_v231_public_corpus.py` (17 tests, all inputs written for the tests). 355 backend tests pass.

## v2.3.0 — Firewall rule-base analysis

- **New engine `app/rulebase/`**: a vendor-neutral rule model (`model.py`) and builders for Cisco ASA (extended access lists, `object`, `object-group network|service|protocol`, port groups, `inactive`, `access-group` binding), Palo Alto PAN-OS (security rules per vsys; `address`, `address-group` static and dynamic, `service`, `service-group`, predefined `service-http`/`service-https`; XML, `set` and brace exports) and FortiGate (policies per VDOM and table in evaluation order; `firewall address` subnet/iprange, `addrgrp`, `service custom`, `service group`, FortiOS predefined services; a policy without `set action` denies).
- Addresses become IPv4/IPv6 ranges and services become protocol and port ranges, merged per rule, so coverage is decided on what rules match. Anything unresolved stays a named token: covered only by "any" or the same name, so it can hide a finding but never invent one. Rules with negated matches, identity or user matches, non-default schedules, PAN-OS categories or HIP profiles, FortiOS internet-service matches, ASA time ranges, source-port or ICMP-type matches are excluded from coverage (or must be matched exactly).
- **11 new checks**:

| Check | ASA | PAN-OS | FortiGate |
| --- | --- | --- | --- |
| Rule never applied: covered by an earlier rule with the opposite action (Medium) | ASA-024 | PANOS-019 | FGT-014 |
| Redundant rule: covered by an earlier rule with the same action (Low) | ASA-025 | PANOS-020 | FGT-015 |
| Clear-text or administrative services open to any source (Medium) | ASA-026 | PANOS-021 | FGT-016 |
| Unused objects (Informational, partial) | ASA-027 | PANOS-022 | (FGT-011 exists) |

- Evidence names both rules with their source lines and describes what each matches (`OUTSIDE_IN line 32 (allow any -> 10.1.1.10 [tcp/80, tcp/443]) is fully covered by earlier OUTSIDE_IN line 31 (deny)`). Exposure is not reported for a rule an earlier deny already blocks. ASA exposure is checked only on access lists bound with `access-group`.
- FortiGate's name-based FGT-010 is unchanged; FGT-014/015 skip any policy FGT-010 already reports, so each policy is reported once.
- PAN-OS dynamic address groups are resolved by evaluating their tag filters (`'tagA' and (tag1 or tag2)`) against configured address tags, for coverage and for the unused-object check. Members registered at run time are not in the file, so a dynamic group always keeps a token and never counts as fully known.
- Performance: coverage uses bounding intervals and name postings to reject most pairs before the full comparison, and is computed once per rule base. A 4,000-entry ASA access list: 0.3 s. The 4,000-policy FortiGate audit: 0.5 s.
- **Fixed**: PAN-OS security rules typed with several fields on one line (`set rulebase security rules R from trust to untrust source any ... action allow`) were stored as one long `from` value, so every PAN-OS policy check misread them.
- Corpus run on 1,678 Batfish configurations: 0 crashes, 0 errors, 0 leaks. On its firewall configurations the new checks report 54 findings; a sample was checked by hand against the source files. That review found and fixed one false positive (dynamic address-group members reported as unused).
- Fixtures `tests/fixtures/rulebase/` (ASA, PAN-OS, FortiGate, each with known shadowed, redundant, exposed and unused cases); `tests/test_v230_rulebase.py` (20 tests). 338 backend tests pass. Coverage: 205 checks across 7 platforms.

## v2.2.1 — Detection accuracy, measured on 1,678 public configurations

A robustness run over Batfish's public test configurations (Apache 2.0) found that a file from any platform NetAudit could not identify was audited as Cisco IOS. IOS XR, F5 BIG-IP, Cumulus, FRRouting and PAN-OS brace-format files all received IOS findings.

- **Stricter Cisco IOS detection.** Distinctive IOS lines (`service timestamps`, `line vty`, `boot-start-marker`, IOS interface names, `ip cef` and similar) count 2; generic lines (`hostname`, `router bgp`, `snmp-server`) count 1. A file needs a score of 2, or 1 with a RANCID header or "cisco" in the filename. A file with only generic lines is reported as unrecognised (GEN-001) instead of being audited with IOS checks.
- **Platforms recognised but not yet audited** are reported as such (GEN-002) and never get another platform's checks: Cisco IOS XR, F5 BIG-IP, Cumulus Linux, FRRouting, Huawei VRP, Check Point Gaia, Linux iptables, HPE Aruba AOS-CX and AOS-S, Dell OS10, MikroTik RouterOS. RANCID `CONTENT-TYPE` headers are honoured.
- **PAN-OS `show config running` brace format**, with or without the outer `config { }`, is converted to the same statements as the XML export, so every PAN-OS check and the CIS benchmark run on it.
- **UTF-16 uploads** (PowerShell `>` redirection, Notepad "Unicode") are decoded instead of being refused as binary.
- **Finding titles and descriptions are redacted** centrally, as evidence already was. Some rules quote the offending configuration line in their description; the reused-secret mask already covered SNMP communities there, and this closes the gap for every other secret pattern.
- Redaction precision: NX-OS `passphrase lifetime` and `key-string password <key>` no longer mask the keyword.
- **Corpus harness** `python -m app.corpus <dir>`: runs detection, every rule family, CIS, documentation and redaction over a directory. It reports crashes, rule errors, CIS checks that could not complete, and any token the redactor removed that reappears in an output. Exit code 1 on any problem. On the Batfish corpus: 1,678 files, 0 crashes, 0 errors, 0 leaks.
- Tests: `tests/test_v221_detection.py` (24 tests). Rule-matrix fragment tests now use a `cisco-` filename, the platform hint a fragment needs. 318 backend tests pass.

## v2.2.0 — CIS Benchmarks

- **CIS Benchmark evaluation** (`backend/app/cis/`) for 10 benchmark releases: Cisco IOS XE 17.x v2.2.2 (84 recommendations) and 16.x v2.2.0 (85), Cisco ASA 9.x v1.1.0 (78), Cisco NX-OS v1.2.1 (62), Juniper OS v2.1.0 (178), Palo Alto Firewall 11 v1.2.1 (79) and 10 v1.3.0 (78), Arista EOS v1.0.0 (33), FortiGate 7.4.x v1.0.1 (64) and 7.0.x v1.4.1 (56). Every recommendation has a check; each returns Pass, Fail, Not applicable or Manual review with its reason, evidence and source line numbers. Checks are written from each benchmark's audit procedure and model platform defaults where the configuration omits them (for example FortiOS `admintimeout`, IOS XE `exec-timeout`). Where a NetAudit check already tests the same thing, the recommendation uses its result.
- **Benchmark selection** from the detected platform and release (show version build first, then the configuration's version line). Classic IOS 15 has no matching benchmark.
- **Scores** per device: Level 1, Level 1 + 2, all; passed ÷ (passed + failed).
- **No CIS text is shipped.** `app/cis/data/*.json` holds recommendation numbers, profile levels and the Automated/Manual flag. Titles are imported from the user's PDF (`POST /api/cis/import`, parsed locally with pypdf). The import accepts only the exact release (version, name and the full set of recommendation numbers must match). Titles are stored in the new `cis_titles` table (migration 5).
- **FortiOS statement flattener** turns backups (including multi-VDOM `config vdom` / `config global` layouts) into path-qualified statements with source lines.
- **Dashboard**: Coverage and compliance > CIS Benchmark (results with filters by result, level and text; evidence per recommendation; PDF import; CSV). **Reports**: a CIS section in HTML and PDF, and a CIS Benchmark sheet in Excel, with the CIS attribution.
- **Fixed (security)**: the redaction pattern for NTP keys masked the algorithm and encryption type on Arista EOS and NX-OS (`ntp authentication-key 1 sha1 7 <key>`) and left the key in clear text. Junos `type sha256 value` keys no longer mask the algorithm. Regression test added.
- `docs/COVERAGE.md` gains a CIS table: recommendations per level, CIS automated/manual, and how many NetAudit decides from the configuration.
- Tests: `tests/test_v220_cis.py` (43 tests: catalogue completeness, every fixture completes with the right benchmark, hardened scores above insecure, release selection, FortiGate checks, flattener, no secrets in any result, PDF title import from a synthetic PDF and rejection of other releases, API, CSV and reports). 294 backend tests pass.

## v2.1.0 — Cisco ASA, Cisco NX-OS, Juniper Junos, Palo Alto PAN-OS and Arista EOS

- **Vendor pack framework** (`backend/app/packs/`): each platform is one module declaring its checks as data, with detection facts, configuration documentation, fix commands and the remediation-script workflow. Every pack check is isolated: a failing check is an ERROR outcome for that check only. Coverage, rule outcomes, reports, audit profiles and the rule catalogue read the packs automatically.
- **97 new checks**: Cisco ASA 23, Cisco NX-OS 19, Juniper Junos 22, Palo Alto PAN-OS 18, Arista EOS 15. Every finding carries fix commands (lock-out risks flagged and commented out in scripts; Junos scripts end with `commit confirmed`, PAN-OS with `validate full` / `commit`).
- **Junos**: hierarchical and `display set` input; inactive and deactivated statements are ignored. **PAN-OS**: running-config XML (parsed with entity expansion disabled) and `set` input. Both are normalised to one statement per line with the source line kept, so evidence line numbers and the source viewer point at the uploaded file.
- **Vulnerability matching** for ASA (both version notations), NX-OS, Junos (ordered R/S releases and ranges), PAN-OS (hotfix-aware; requires `show system info`) and EOS. Bundles now include `juniper:junos`, `paloaltonetworks:pan-os` and `arista:eos`, ASA's application CPE, CPE update fields (Junos `r3-s5`, PAN-OS `h4`) and the vendors' own CNA version data. Feature prerequisites are evaluated in each platform's syntax (ASA web server = `http server enable` or WebVPN; PAN-OS GlobalProtect; Junos J-Web); prerequisites in another platform's namespace are not applied.
- **Redaction** for Junos (`encrypted-password`, `$9$` secrets, SNMP community names in either format), PAN-OS (`phash`, community strings, `-AQ==` values, XML secret elements), EOS (`secret sha512`) and ASA host-line communities. Words after "password" in policy statements (`no password strength-check`, `password minimum-length 12`) are no longer masked.
- **Coverage statement** `docs/COVERAGE.md`, generated by `python -m app.coverage_statement`.
- Uploads accept `.xml`, `.set` and `.log`. Samples for every platform in `samples/`.
- Tests: `tests/test_v210_vendors.py` (39 tests: every new check fires on an insecure configuration, hardened configurations give no findings, line numbers, redaction, outcomes, fix commands, documentation, version matching, prerequisites, XML entity protection, API end to end). 250 backend tests pass. Cisco IOS results on the reference router are unchanged.

## v2.0.3 — Vulnerability data and STIGs from public mirrors, built-in STIG checks

- **Offline NVD feed for bundles**: `intel_builder build --nvd-feed CVE-all.json.xz --kev-file ...` reads the Fraunhofer FKIE nvd-json-data-feeds release and the CISA KEV catalog (both on GitHub) without network access during the build. One record per CVE with all affected OS families; vendor (CNA) affected-version data is used as well as NVD CPE data, so CVEs NVD has not analysed are covered; Cisco advisory IDs (cisco-sa-*) and Fortinet FG-IR IDs are taken from references; feature prerequisites are inferred from the advisory's opening sentence.
- **IOS XE version ranges** are now evaluated (17.6 < 17.6.6 < 17.6.6a < 17.6.7). Classic IOS, ASA and NX-OS stay exact-version only.
- **Fixed**: NVD escapes brackets in classic IOS versions in CPE strings (`15.2\(7\)e4`); the builder kept the backslashes, so classic IOS devices never matched. Bundles built with v2.0.0–v2.0.2 should be rebuilt.
- **SCAP data streams** (SCAP 1.2–1.4, e.g. the NIWC Atlantic SCC benchmarks) import as STIGs, with XCCDF 1.2 IDs normalised to V-/SV- IDs.
- **Built-in STIG checks** for Cisco IOS / IOS XE: all 42 NDM rules (shared by the IOS XE Router/Switch and IOS Router/Switch NDM STIGs) and 15 RTR rules (14 built-in, 1 through CISCO-080), following DISA's check text. Results are stored with each audit and used unless a reviewer result or explicit bindings exist. Rules only a person can decide return Not Reviewed with the evidence.
- **Nipper comparison**: `--stig` compares STIG results per V-ID; each CVE or advisory only Nipper reports gets a reason.
- Compared with Nipper on an IOS XE 17.6 router: STIG status agreed on 37 of 42 NDM rules. The 5 differences follow DISA's check text (persistent logging not enabled is Not Applicable, an explicit log buffer size is required, call-home and banner wording are left for review).
- Tests: 210 backend tests pass.

## v2.0.2 — Validation kit, STIG Viewer export, configuration documentation

- **Sanitiser** (`python -m app.sanitize`): makes configurations shareable while keeping them audit-equivalent. It uses prefix-preserving IPv4 pseudonymisation and same-shape synthetic secrets (type 7 re-encoded, hashes format-preserving). Reused community strings, hostnames, users, domains, descriptions, banners, SNMP location/contact, serials, e-mail addresses, certificate dumps and FortiOS names are replaced. `--verify` proves NetAudit gives identical findings before and after; it does on the reference router, the samples and a real IOS XE router.
- **Nipper comparison** (`python -m app.nipper_compare`): parses a Nipper HTML report (best-practice items, NIST NVD CVEs, Cisco PSIRT advisories, STIG summary) and compares it with NetAudit on the same configuration. It writes a Markdown summary and CSV. The mapping of 40 Nipper item IDs to NetAudit checks comes from an item-by-item review of both tools; unknown items are listed for review. On an IOS XE router reviewed item by item, 30 of 34 comparable items matched.
- **STIG Viewer checklist export** (`.ckl`, STIG Viewer 2 format) per device, from the DISA STIG screen and `GET /api/audits/{id}/stig/{benchmark}/checklist/{file}`.
- **Configuration documentation** in HTML, PDF and Excel reports. Cisco: interfaces (address, VRF, status, ACLs), routing processes and static routes, local users (credential storage type only), AAA servers, management lines, ACLs and where they are applied, and management services. FortiGate: interfaces with admin access, policies, syslog, NTP and admin timeout. Values pass through redaction and the reused-secret mask.
- Tests: `tests/test_v202_tools.py`, plus a .ckl test; 205 backend tests pass.

## v2.0.1 — Reused-secret redaction fix

- **Security fix.** An SNMP community string that is also used as an SNMPv3 group, view or user name (seen on a real IOS XE router) was masked on its own `snmp-server community` line but appeared in other findings' descriptions and evidence, and therefore in every report format. This also affected v1.6.x and v1.7.x. NetAudit now collects the secret values a configuration defines (SNMP communities, including `snmp-server host … version 1|2c` and FortiOS community names) and masks every reuse of them: finding titles, descriptions, sections and evidence; stored snapshots and the source viewer; and configuration comparison diffs. Regression test: `test_reused_community_string_never_appears_anywhere` checks the API response, CSV, Excel, PDF, HTML, source viewer, fix script and comparison.
- **More evidence line numbers.** ACL analysis evidence (`ACL: NAME`, `seq N …`) now points at the ACL header and the referenced entry, and evidence that quotes only the start of a configuration line is matched to that line.
- Action for v1.6–v2.0.0 users: reports generated earlier for devices that reuse a community string may contain it. Regenerate them and destroy the old copies.

## v2.0.0 — NetAudit Pro 2.0

Detection results are unchanged: for the same configuration, the 2.0 engine produces exactly the v1.7.1 findings (rule, section, evidence, severity and finding ID), which the new tests check on every sample.

### Assessment
- **Evidence line numbers.** Each evidence line found in the uploaded file carries its line number (1-based, in the file as uploaded, including any terminal preamble). Derived lines such as "… and 12 more entries" have none. The dashboard links each number to a source viewer.
- **A result for every check.** Rule families run in isolation; every check for the device's platform reports PASS, FAIL, NOT_APPLICABLE, MANUAL_REVIEW, NOT_ASSESSED or ERROR with a reason. A family that raises an exception marks its checks ERROR, the audit continues and the error is listed in the audit and in the report's limitations. Absence of a finding counts as PASS only where the control catalogue says the check is complete and applicable.
- **Fingerprints.** Findings get a cross-audit fingerprint from device identity, check, section and evidence, independent of the backup file name. Public finding IDs keep the v1 derivation.
- **Priority (P1–P4)** from severity × exposure × business criticality (× 1.5 for CISA KEV on vulnerabilities). Device exposure is a new inventory field.
- **Fix commands** for 40 checks (Cisco IOS/IOS XE and FortiGate), filled with interface, VTY and port names from the evidence, never with secrets. Per-device fix scripts; commands that can lock administrators out are disabled with a REVIEW comment and placed last. None is marked as validated on a device.

### Vulnerability intelligence
- Signed offline bundles (Ed25519 over a manifest of SHA-256 file hashes). Import rejects unknown signers, bad signatures, modified files, extra files, unsafe paths and Cisco version ranges.
- Version grammars per OS family: exact match for IOS, IOS XE, ASA and NX-OS; numeric ranges for FortiOS. A configuration that only shows the release train (for example `version 17.6`) is not matched and the reason is shown.
- Statuses: affected (version and all listed prerequisites match), potentially affected (version matches, prerequisites not evaluated), manual review (a prerequisite could not be evaluated), not affected (a prerequisite is contradicted). Nine prerequisite checks (web UI, SNMP, IKEv1/IKEv2, SSH, BGP, OSPF, FortiOS SSL-VPN and HTTPS admin access).
- `python -m app.intel_builder` builds bundles from the NVD CVE API 2.0 (paced to NVD's limits), the CISA KEV catalogue and the Cisco PSIRT openVuln Software Checker. It was tested with recorded responses, not against the live services.
- Vulnerabilities screen, workflow per match, re-matching existing audits, report section and Excel sheet.

### Compliance
- DISA STIG import (ZIP or XCCDF, XML entities and DTDs refused). Bind NetAudit checks to STIG rules; results follow a fixed truth table; reviewers record manual results with justification (Admin or Reviewer). Bindings carry over to a newer release of the same STIG by STIG ID. Checklist CSV export. No STIG or CIS content ships with NetAudit.

### Workflow
- Re-test comparison between two audits of a project (fixed, still open, new) with CSV export.
- Suppression rules for one section, one device or a whole project, with optional expiry and optional second-person approval (organization setting). Applied to later audits automatically and recorded in the finding note.
- Due dates on findings.

### Security and operations
- Organization isolation: memberships for non-admin users; every audit, project, evidence, device, suppression, STIG checklist, summary and activity route is scoped; out-of-scope objects return 404. Existing non-admin users keep access to every existing organization after the upgrade.
- TOTP two-factor sign-in with QR enrolment, 8 single-use recovery codes, replay protection and admin reset. Secrets encrypted at rest.
- Hash-chained, append-only activity log with verification.
- Encrypted, redacted configuration snapshots (AES-256-GCM, key file or `NETAUDIT_DATA_KEY`), per-organization policy.
- Backup download (database copy, evidence, snapshots, manifest; key excluded).
- Versioned migrations (`schema_migrations`); a v1.7.1 database upgrades in place on first start (tested against a real v1.7.1 database).
- New dependencies: `cryptography`, `defusedxml`, `segno`.

### Reports
- Evidence with line numbers, suggested commands, priority, first-seen and due date; software vulnerabilities section; "what was checked" summary and the checks that did not complete, in HTML and PDF. CSV and Excel gain the new columns; Excel gains Vulnerabilities and Rule Results sheets.

### Tests
- `tests/test_v200.py` (24 tests): engine parity with v1, outcome completeness, error isolation, line numbers, fingerprints, fix scripts, cross-organization access, suppressions and approval, re-test delta, bundle signature and tamper checks, conservative matching, builder parsing, STIG import, binding, review and export, XXE refusal, TOTP flow, activity-log tamper resistance, snapshot encryption and redaction, backup contents and the v1.7.1 upgrade. 200 backend tests pass.

### Not in this release
Planned: PostgreSQL and SQLAlchemy/Alembic, background job API, OIDC/SAML, Docker deployment, and rule packs for Cisco ASA, NX-OS, Junos, PAN-OS and EOS.

## v1.7.1 — One-click start

No change to detection, scoring or reports.

- **`start.bat` (Windows) and `start.sh` (Linux, macOS).** Double-click to start. The first run finds Python 3.10+, creates `backend\.venv` and installs the packages; later runs start in seconds. Packages are reinstalled only when `requirements.txt` changes. It runs in Command Prompt, so PowerShell execution-policy restrictions do not apply. Clear messages when Python is missing or package installation fails.
- **One process, one address.** The API now serves the built dashboard when `frontend/dist` exists, so the browser opens http://127.0.0.1:8000 and Node.js is no longer needed to run the tool. The release ZIP includes the built dashboard. API routes always take precedence.
- **Launcher (`backend/run.py`).** Binds to 127.0.0.1, uses the first free port from 8000 to 8020 (or `--port`), waits until the server answers and then opens the browser (`--no-browser` to skip).
- **Dashboard security headers.** Strict Content-Security-Policy (scripts from the same origin only, no framing, no external connections), long caching for hashed assets and no caching for `index.html`. JavaScript, CSS, font and SVG types are set explicitly, so a Windows registry that maps `.js` to `text/plain` cannot break the dashboard.
- **Offline computers.** `tools\download-wheels.bat` collects the packages on a connected computer; `start.bat` installs from the `wheels` folder without internet.
- **Optional single-file executable.** `tools\build-windows-exe.bat` and `tools\netaudit.spec` build `NetAuditPro.exe` with PyInstaller. It needs no Python or Node on the target and stores data in `%LOCALAPPDATA%\NetAudit Pro`.
- **Settings file.** `netaudit-settings.example.bat` shows how to enable sign-in or change the port and data location; copy it to `netaudit-settings.bat` and `start.bat` loads it on every start.
- New public endpoint `GET /api/ui` reports the version and whether the dashboard is being served.
- `tests/test_launcher_v171.py`: CSP and caching headers, explicit content types, API precedence, dashboard detection, public status endpoint and port selection. 175 backend tests pass.

## v1.7.0 — Dashboard and report redesign

No change to detection logic or scoring. Results for the same configuration are identical to v1.6.1.

### Dashboard
- **New layout.** A sidebar with Overview, New audit, Findings, Coverage and compliance, Devices, Audit history, Compare configurations, Audit profiles and Settings replaces the single long page. Each view has its own URL (`#/findings?sev=High&device=EDGE-1&id=NA-…`), so filtered lists and single findings can be bookmarked and shared.
- **Overview.** Rating and risk score, a posture strip with one mark per open finding (most severe first, hover for the title, select to open), open/critical-or-high/coverage/closed counts, the most significant issues (one per rule), open findings by domain as stacked bars, the project risk trend and the device list. Every chart and number links into the matching filtered findings.
- **Findings workspace.** Master/detail layout with search across titles, rule IDs, sections and evidence; severity, status, device and domain filters; four sort orders; severity group headings; arrow-key and `j`/`k` navigation. The detail pane shows what was found, why it matters, evidence (with copy), the recommended action, the remediation workflow and framework references. Workflow edits show unsaved state and can be discarded.
- **Bulk updates.** Select several findings and set their status in one step; the risk score is recalculated.
- **Coverage and compliance.** Control status by domain, a per-device control register that opens on failed and manual-review controls, baseline profiles and framework mapping in tabs.
- **Devices.** Inventory with owner, location and business criticality editing and a risk trend across audits (previously only available through the API).
- **Audit profiles.** Rules are listed with their titles, can be filtered and enabled or disabled in bulk, and all changes are saved together instead of one request per checkbox.
- **Settings.** Theme (system, light, dark), change your own password, user and role management for admins (add, change role, disable, reset password, sign out everywhere) and the activity log. These APIs existed but had no interface.
- **Design.** Graphite and steel neutrals with one accent colour; severity colours are always paired with a text label. IBM Plex Sans and Plex Mono are bundled with the build (`@fontsource`), so the interface needs no internet access. Designed light and dark themes, visible keyboard focus, a skip link, reduced-motion support, forced-colours support and a responsive layout down to phone width.
- The frontend is split into `views/`, `components/`, `store.tsx` and `api.ts` instead of one 450-line component.

### Reports
- HTML and PDF share one report model (`app/report_model.py`), so both contain the same sections in the same order: cover with rating, posture strip and scope; executive summary with a plain-language narrative and the most significant issues; findings by domain; devices; detailed findings grouped by severity; control coverage with per-device registers and manual-review items; framework reference summary; method, limitations and severity classification; and a findings index.
- Each finding reads as *What we found*, *Why it matters*, *Configuration evidence*, *Recommended action*, then workflow and framework references.
- **HTML report:** one offline file with a sticky contents panel, severity/status/device filters, search, a live "Showing X of Y" count and a print button. Print styles produce numbered A4 pages ("Page n of N").
- **PDF report:** numbered pages ("Page X of Y"), evidence tables that split across pages instead of failing, and finding cards kept together where they fit.
- Narrative grammar is correct for single and zero counts.

### Tests
- `tests/test_reports_v170.py`: the HTML report has no external resources; configuration content is escaped; every finding ID appears; findings are ordered by severity and only open findings are counted; the most significant issues list each rule once; PDF pages are numbered against the real total and include every finding ID; an audit with no findings renders.
- 169 backend tests pass.

### Upgrade notes
- Existing databases work unchanged. Run `npm ci` in `frontend` to install the two new font packages.

## v1.6.1 — Context-aware ACL engine, management-plane checks and commercial-auditor parity

Compared item by item with a commercial configuration auditor on an IOS XE 17.6 router: NetAudit matched 29 of its 40 best-practice items, consolidated 5, and deliberately omitted 6 (false positives, obsolete advice or no issue present). It also reported 17 issues the other tool missed. The comparison itself is not published because it describes a real device.

### New: ACL analysis engine (`app/acl_engine.py`, `app/cisco_acl_rules.py`)
- **Exact entry model.** Each ACL entry is modelled as (base, wildcard) address sets, port intervals, protocols and resolved `object-group network/service` definitions. Containment between entries is computed bitwise, so redundancy and shadowing are proven, not guessed. Entries that can't be modelled (time-ranges, fragments, unresolved groups) never "cover" another entry.
- **Usage context.** Each ACL is classified by how it's used: interface traffic filter, management (VTY, SNMP, NTP, HTTP), route filter (distribute-list, route-map), NAT, QoS, crypto, or unused. Only interface-bound ACLs are analysed for permitted services. This avoids a major false-positive source we observed in the commercial report, where EIGRP route filters were analysed as packet filters.
- **New rules:**
  - CISCO-058: interface ACL permits all traffic (High).
  - CISCO-059 / CISCO-060: permits from any source / to any destination.
  - CISCO-061: permits all IP protocols.
  - CISCO-062: administrative services; CISCO-063: clear-text services; CISCO-064: sensitive services; CISCO-084: legacy diagnostic services.
  - CISCO-065: entries without logging; CISCO-066: no explicit logged final deny.
  - CISCO-067: non-contiguous wildcard masks.
  - CISCO-068: management ACLs permitting ranges larger than /24.
  - CISCO-069: routed interfaces without an inbound ACL.
  - CISCO-082: route filter referencing an undefined ACL.
- **Reworked rules:**
  - CISCO-012 now reports every entry fully covered by an earlier one: Medium when the actions conflict, Low when merely redundant.
  - CISCO-011 is aggregated per ACL.
  - CISCO-013 is one aggregated finding that now includes numbered ACLs, because the full reference index makes this safe.
  - CISCO-009 is now "management or service ACL permits any source".
  - CISCO-014 is resolved through the same context index.

### New: routing security evaluated per interface and peer (`app/cisco_routing.py`)
- EIGRP (CISCO-021) and OSPF (CISCO-019) map `network` statements, including classful defaults and `ip ospf <pid> area`, to the interfaces they cover. Passive, shut-down, loopback and VRF interfaces are excluded. Authentication is then required on **every** participating interface. One authenticated interface no longer vouches for the others.
- BGP (CISCO-020) understands peer-groups and ignores administratively shut-down neighbors.
- CISCO-081: authentication configured for a non-existent EIGRP process, or referencing an undefined key chain.

### New: management-plane, credential and hygiene checks (`app/cisco_mgmt_rules.py`)
- CISCO-070: NTP access groups that allow control queries (peer, serve, query-only).
- CISCO-071: VTY lines allowing outbound Telnet or all protocols.
- CISCO-072: no lockout for failed local logins.
- CISCO-073: password policy not applied to local accounts. One finding replaces five separate complexity and age findings.
- CISCO-074: weak routing, AAA or NTP keys.
- CISCO-075: shared secrets stored as type 7 or in clear text.
- **SNMP:** CISCO-076 (community without a view), CISCO-077 (no TFTP server list where a read-write community exists), CISCO-078 (weak community string).
- **Banner and interfaces:** CISCO-079 (no exec banner), CISCO-080 (unused interfaces not shut down).
- CISCO-083: route-maps never applied.
- CISCO-026 now also fires when SSH is in use with the default 120 s negotiation timeout.
- **Secret handling.** Type 7 values are decoded in memory only to assess strength. No decoded value is ever written to a finding, the database or a report; tests scan CSV, XLSX, HTML and PDF output. (The commercial report printed the decoded BGP key in plain text.)

### Accuracy fixes
- **CISCO-035:** every SNMPv3 `auth` group is reported, even when a `priv` group with the same name exists. These are separate groups on IOS.
- **CISCO-042/043:** subinterfaces whose parent interface is shut down are excluded.
- **CISCO-008:** the evidence lists interfaces that have explicit `cdp enable`.
- **CISCO-017:** `enable algorithm-type … secret` is recognised.
- **Session logs:** PuTTY/SecureCRT logs are handled. Only the running-configuration region (from "Building configuration" to `end`) is audited, so prompts and `show ip interface brief` output are never parsed as commands.
- **Device facts:**
  - The chassis model and serial come from `show inventory` when present.
  - The exact software build is taken from the boot image, for example `17.06.06a`.
  - GEN-003 flags a licence UDI serial that doesn't match the chassis serial.

### Scoring and benchmarks
- **Risk score** = 100 × (1 − ∏(1 − f)) over open findings (Critical 0.40, High 0.20, Medium 0.07, Low 0.02). The band is the highest open severity. The v1.6.0 sample with zero Critical findings scored 100/Critical; it is now banded High.
- **Benchmarks** take each control's status from the coverage engine, so controls whose feature is absent report "Not Applicable" instead of "Pass". In v1.6.0, a configuration with no VTY lines passed "Restrict inbound VTY access".
- **Coverage catalog:** the Cisco catalog grows from 69 to 98 controls, and every built-in rule now maps to a control (enforced by a test). EIGRP, OSPF and BGP controls move from partial to implemented.

### Platform
- **Streaming request-size cap.** The cap now counts body bytes as they arrive, so chunked uploads without a Content-Length are also stopped (413).
- **Persistent login lockout.** Lockout state is stored in SQLite, so it survives restarts and is shared between worker processes.
- **Dashboard.** Benchmark controls show Not Applicable and Manual Review in amber, not green.

### Tests
- 161 backend tests (up from 105).
- A pinned regression router test fixes the full expected result, a performance bound and secret non-disclosure across all report formats. In the public repository this is `test_lab_router.py` on a synthetic router.
- `test_rule_matrix.py` adds must-fire and must-not-fire cases for 41 rules. A guard test fails the build if any built-in rule has no test.
- **Updated behaviour:**
  - Numbered ACLs can now be reported as unused.
  - The catalog test now asserts that every rule is mapped, instead of checking a fixed control count.

### Upgrade notes
- Re-run audits to get v1.6.1 results. Stored audits keep their original findings, but their risk score is recalculated when the next workflow change is made.
- Custom profiles with an explicit rule selection do not enable the new rules automatically; profiles set to "all rules" and the built-in profiles do.

## v1.6.0 — Security hardening and detection accuracy

### Security
- **Token forgery fixed.** With `NETAUDIT_AUTH_ENABLED=true` and a missing or short `NETAUDIT_TOKEN_SECRET`, v1.5.0 accepted tokens signed with an empty key, allowing anyone to act as an existing administrator. The API now refuses to start in that state, and token verification rejects every token unless a secret of at least 32 characters is configured.
- **Per-route RBAC.** Authorization no longer matches substrings of the URL path. In v1.5.0, a Reviewer could modify inventory metadata through a path containing `/findings/`. Every route now declares its allowed roles, and `test_every_api_route_declares_a_role_dependency` enforces this.
- **Session invalidation.** Tokens carry a per-user token version. Password changes, administrator resets, role changes, deactivation and `POST /api/users/{u}/revoke-sessions` end all existing sessions.
- **Login protection.** After 5 failed attempts per username, sign-in is locked for 15 minutes (`429` with `Retry-After`). There is also a higher per-client-address limit. Unknown usernames take the same PBKDF2 time as known ones (no timing oracle). Failed sign-ins are recorded in the activity log.
- **Password management.** New `POST /api/auth/change-password` (self-service) and `POST /api/users/{u}/reset-password` (Admin).
- **Spreadsheet formula injection fixed.** CSV and XLSX cells beginning with `= + - @` (including full-width forms) are written as literal text.
- **Credential redaction.** New `app/redaction.py` is applied to every finding's evidence, custom-check evidence and configuration diffs. It covers Cisco secrets and passwords, key strings, TACACS+/RADIUS keys, OSPF/NTP keys, ISAKMP and IKEv1/v2 PSKs, SNMP communities and SNMPv3 auth/priv passphrases, FortiOS `set …password/secret/psk/key…`, FortiOS SNMP community names and multi-line PEM private keys. v1.5.0 left 8 of 12 tested credential formats unredacted in diffs, and custom checks copied whole lines, including PSKs, into reports.
- **Evidence uploads.** File content must match the extension (PNG/JPEG/PDF magic bytes, UTF-8 text). The content type is derived from the extension, never from the client. Downloads are served with `nosniff` and verified against the stored SHA-256. Orphaned files are removed if the database write fails.
- **Upload hardening.** Whole-request size cap, rejection of binary uploads, path components stripped from file names, duplicate file names disambiguated.
- **Security headers** on all API responses. CORS is restricted to configured origins, with no credentials.
- **Offline-first dashboard.** The Google Fonts import was removed; the dashboard makes no external requests.

### Finding workflow and scoring
- Every finding has a unique, deterministic `finding_id` (stable across re-audits of the same file) and an affected `section`.
- `PATCH /api/audits/{id}/findings/{finding_id}` updates exactly one finding. In v1.5.0, updating one instance changed every instance of the rule in the file. The legacy route returns `409` when a rule has more than one instance.
- Workflow updates are atomic (`BEGIN IMMEDIATE`), so concurrent reviewers or workers cannot overwrite each other. The unbounded in-memory audit cache was removed.
- Risk scores are recalculated on every workflow change. `Closed` and `False Positive` no longer count; `Accepted Risk` still does. In v1.5.0, an audit with every finding closed stayed at 100/Critical.
- Profiles can no longer hide `GEN-*` scope notices.

### Cisco IOS / IOS XE accuracy
- **Defaults are modelled.** `show running-config` hides defaults, so these checks now fire when the hardening command is absent, not only when an insecure command is explicitly present: `no ip source-route` (CISCO-022), `no ip bootp server` (CISCO-024), `no cdp run` (CISCO-008), `ip ssh version 2` (CISCO-025), and `no ip proxy-arp` / `no ip redirects` on routed, non-shutdown interfaces (CISCO-042/043). v1.5.0 reported **Pass** for all of these on an unhardened device.
- **False positives removed.**
  - A missing `exec-timeout` means the 10-minute default, so CISCO-028/029 now fire only for `0 0`, `no exec-timeout` or more than 10 minutes.
  - VTY login (CISCO-056) is evaluated against AAA method lists, including the implicit `default` list. A hardened AAA device no longer gets a High finding.
  - CISCO-030 ignores line passwords under `aaa new-model`.
- `no service password-encryption` is no longer accepted as compliant (CISCO-004).
- Every VTY range is checked for an access-class (CISCO-010). v1.5.0 checked only the last one.
- **SNMP:** new rule **CISCO-057** for SNMPv3 `noauth` groups. CISCO-035 reports every authNoPriv group. CISCO-034 evaluates each community and understands `view … RO <acl>`.
- NTP: servers without a `key` are flagged when `ntp authenticate` is on.
- **Parser:** banner bodies are no longer parsed as commands. The new indentation-aware block model (`ios_blocks`) has a conservative fallback for flattened exports.
- Single-pass ACL reference index (adds `ipv6 traffic-filter`, class-map `match access-group`, HTTP access-class, quiet-mode and more). Linear ACL shadow detection.
- Named-mode EIGRP authentication is recognised.

### FortiGate accuracy
- New FortiOS tree parser (`config/edit/set/next/end`) with VDOM context, nested tables (for example `config ipv6` under interfaces) and multi-line quoted values.
- FGT-003 now applies only to enabled **accept** policies. v1.5.0 flagged explicit deny-all policies as High.
- FGT-004 requires `set status enable` on a syslog, FortiAnalyzer or FortiGuard log destination. Full backups always contain a disabled FortiAnalyzer section, which previously suppressed the finding.
- FGT-005 fires only on an explicit `ntpsync disable`, since FortiGuard time sync is the default.
- FGT-001 also checks `ip6-allowaccess`.
- FGT-006/007/011 are aggregated into one finding per device, listing the affected policies or objects. For example, 2,000 undocumented policies now produce 1 finding instead of 2,000.
- Object relationships are resolved per VDOM, with fallback to global objects.

### Platform identification
- Detects Cisco IOS vs **IOS XE**, **Cisco ASA**, **Cisco NX-OS**, **Juniper Junos**, **Arista EOS** and **Palo Alto PAN-OS**. In v1.5.0 all of these were audited with IOS rules. Identified platforms without a rule pack receive a `GEN-002` scope notice and an all-`Not Assessed` coverage catalog.
- Device facts: ASA/NX-OS versions, and IOS XE `license udi` PID/serial.

### Coverage
- Vendor-specific catalogs: Cisco IOS/IOS XE (69 controls, adds SNMP-006) and a new FortiGate catalog (28 controls: 13 automated or partial, 11 manual, 4 not assessed). In v1.5.0 the Cisco catalog was applied to FortiGate devices, producing 13 meaningless Cisco "Pass" results. Coverage summaries include per-vendor coverage.

### Performance and persistence
- FortiGate duplicate and shadow analysis uses per-token posting-list indexing: 4,000 policies take about 0.3 s instead of 83 s. A randomised test proves identical results to the brute-force algorithm.
- Audits and comparisons run in a worker thread, so the API stays responsive during large audits.
- SQLite connections are always closed. Also new: WAL journal, busy timeout, enforced foreign keys, audit summary columns (listings no longer parse every stored audit) and an automatic migration for existing databases.

### Reports and dashboard
- Reports show finding ID and affected section. Fixed the PDF cover metadata overflowing the page, the clipped executive-summary metric cards, and unreadable table headers (dark text on navy).
- The dashboard uses finding IDs for workflow, accepts `.backup`/`.bak`, shows OS name, and displays the correct version.
- Frontend dependencies are pinned to exact versions with a lockfile (React 19.3.1, Vite 8.3.8, TypeScript 5.9.3). `tsc` strict build passes.

### Tests
- 105 backend tests (from 45), including API/RBAC structure, forged-token rejection, lockout, session invalidation, single-instance workflow updates, re-scoring, formula neutralisation, evidence validation, default-aware IOS checks, AAA-aware VTY login, banner safety, platform detection, VDOM parsing, FortiGate fixes, shadow-analysis equivalence, a performance bound and redaction patterns.
- Two v1.5.0 tests were updated because they encoded the old false-positive behaviour (exec-timeout default, single catalog).

### Upgrade notes
- Existing databases migrate automatically on start-up. Existing audits get finding IDs when loaded.
- Rule semantics changed for CISCO-004/008/022/024/025/028/029/042/043/056 and FGT-003/004/005. Re-run audits to get v1.6.0 results; stored v1.5.0 audits are not re-evaluated.
- Clients using `PATCH …/findings/{filename}/{rule_id}` should switch to `…/findings/{finding_id}`.
