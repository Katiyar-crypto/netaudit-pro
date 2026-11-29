# NetAudit Pro 2.4.0 compared with Titania Nipper

This file records a side-by-side run of NetAudit and Nipper on the same configurations. It lists what each tool found and what was wrong in NetAudit. Those errors are fixed in v2.4.0. Nipper's mistakes, confirmed against the configuration files, are listed too.

## Method

- **Input.** The NetAudit-Nipper-Configs pack: 18 configurations from public projects (Cisco CML community labs, Batfish, FortiGate Terraform templates, NetAudit's own synthetic fixtures). No customer or production configuration was used.
- **Nipper.** The user ran the pack through Nipper and supplied 14 PDF reports: security audit, NVD and Cisco PSIRT vulnerability audits, the three CIS reports (IOS XE 17.x, ASA 9.x, FortiGate 7.0.x), configuration, raw configuration, filtering complexity, PCI DSS 4.0, NIST SP 800-171, CMMC Level 1, the index, and the CIS excluded-devices list.
- **Coverage.** Nipper imported only 6 of the 18 files, so only those 6 are compared: one ASA, one FortiGate, two NX-OS and two IOS XE 17.3 routers. The other 12 are classic IOS, an ASA from CML, EOS, Junos, PAN-OS and further FortiGate samples.
- **NetAudit.** The v2.4.0 engine was run on the same files: best-practice checks, CIS evaluation and vulnerability matching. The vulnerability bundle was built from the FKIE NVD mirror of 25 November 2026 and the CISA KEV catalog.
- **Scoring.** Each Nipper finding on each device was put into one of three groups:
  - **matched**: a NetAudit check reports the same weakness on that device.
  - **Nipper error**: the configuration shows the finding is wrong, or Nipper's own reports contradict each other.
  - **not adopted**: a deliberate choice. These are informational items, design choices, or items another NetAudit check already covers.

  Any finding outside these groups counted as a NetAudit gap and was fixed before release. All scoring scripts read the PDFs locally. No Nipper program data and no report wording are used in NetAudit.

## Best-practice findings

Nipper reported 76 distinct findings, 165 device–finding pairs in total.

| Device | Matched | Nipper error | Not adopted |
|---|---|---|---|
| IOS XE router 1 | 19 | 2 | 4 |
| IOS XE router 2 | 20 | 2 | 6 |
| NX-OS switch 1 | 14 | 3 | 7 |
| NX-OS switch 2 | 15 | 1 | 9 |
| ASA | 21 | 1 | 11 |
| FortiGate | 21 | 3 | 6 |
| **Total** | **110** | **12** | **43** |

No NetAudit gap remains. NetAudit also reports 23 device findings that are not in Nipper's report. Examples:

- **IOS XE routers**: no enable secret, AAA new-model off, SSH version 2 not enforced, and proxy ARP and ICMP redirects left on.
- **NX-OS**: a BGP neighbour without authentication.
- **ASA**: shadowed and redundant access-list entries, and unused objects.

### Gaps found in NetAudit and fixed in v2.4.0

| Area | New or corrected check |
|---|---|
| Cisco IOS / IOS XE | CISCO-085: configuration change logging (`archive` / `log config` / `logging enable`). CISCO-086: TCP keepalives in and out. CISCO-087 (Critical): a well-known default password in clear text or type 7, which NetAudit decodes locally. The password is never shown. |
| Cisco IOS / IOS XE | Configurations saved without indentation, such as some CML exports, are re-indented before auditing. Before this fix, interface and line settings in such files were read as global, so interface-level checks and many CIS recommendations gave wrong results. Line numbers are unchanged. |
| Cisco NX-OS | NXOS-020: user with neither a password nor an SSH key. NXOS-021: MD5-crypt (`$1$`) password hashes; SHA-256 crypt (`$5$`) is not flagged. NXOS-022: CDP enabled. NXOS-023: trunk without an allowed-VLAN list; vPC peer-links and port-channel members are excluded. NXOS-024: access/edge port without BPDU guard. NXOS-025: IP source routing not disabled, which is on by default per the DISA STIG and CIS. |
| Cisco ASA | ASA-028: no console timeout. ASA-029: proxy ARP on security-level 0 interfaces. ASA-030: scanning-threat detection off. ASA-031: interface access rule permitting traffic to any destination. ASA-004 now also catches `ssh version 1 2`, which allows both versions. |
| FortiGate | FGT-017: password policy disabled. FGT-018: no pre-login banner. FGT-019: admin lockout weaker than 3 attempts or 15 minutes. FortiOS defaults are modelled. |

### Nipper errors confirmed against the configurations

- An NX-OS user with a type 5 password was reported as having no password. Nipper appears to have read only the separate `passphrase lifetime` line. Only the account whose password is `!` really has none.
- SHA-256-crypt (`$5$`) NX-OS hashes were treated as weak MD5. Only `$1$` is MD5-crypt.
- "Trunks allow all VLANs" and "no BPDU guard" were reported on the IOS XE routers. Their only interfaces are routed (Layer 3). On an NX-OS switch, the same finding was raised for the vPC peer-link, which must carry every vPC VLAN.
- A FortiGate session-timeout finding was raised although the FortiOS default is 5 minutes. A console-timeout finding was raised too, but `admintimeout` also covers console sessions. The FortiGate was also reported as having no time synchronisation, although FortiOS synchronises with FortiGuard by default.
- An ASA "any port" finding came from the `SPLIT` standard ACL. That is a VPN split-tunnel list and filters no traffic.
- The CIS results contradict the security audit. For example, the CIS report passes TCP keepalives and configuration change logging on the IOS XE routers, while the security audit flags both as missing. The CIS report passes the vty access-class recommendations, but no access-class is configured. It also passes "unused interfaces shut down" on the ASA, whose only two interfaces are both in use.

## CIS Benchmark results

These are recommendations where both tools gave a result. The remaining differences were checked one by one.

| Device | Agree | Differ | Why they differ |
|---|---|---|---|
| IOS XE 17.x (each router) | 32–35 | 33–34 | Mostly Nipper errors. Examples: EIGRP, OSPF and BGP recommendations failed on routers that run none of them; vty access-class passed with none configured; a loopback passed although it has no address and is shut down; `ip ssh version 2` marked not applicable although SSH is enabled. A few are Nipper "manual" results that NetAudit decides from the configuration. |
| ASA 9.x | 24 | 6 | Four are Nipper errors or Nipper "manual" results NetAudit decides. Two are default handling (`dns-guard` and SNMP traps are on by default). |
| FortiGate 7.0.x | 13 | 10 | Mostly Nipper "manual" results NetAudit decides from the configuration, such as IPS sensors on accept policies, local-in policies and admin ports. One is SNMPv3-only, which passes when SNMP is not configured at all. |

NetAudit changes made after this review:

- **CIS ASA 1.6.2.** ASA 9.12 and later support only SSH version 2, so an absent `ssh version 2` now passes on those releases. It fails on earlier releases or when version 1 is allowed.
- **CIS IOS XE 2.3.1.x and 2.4.3.** When no NTP server is configured, the NTP authentication and NTP source recommendations are now not applicable. The missing NTP server is reported once, under 2.3.2. This matches how NetAudit already treats AAA source-interface when no AAA server exists.
- **IOS XE defaults.** Checked against vendor and CIS documentation: `ip source-route` is enabled by default on IOS XE, so NetAudit still flags it. CDP is likewise still flagged when no `no cdp run` is configured.

## Vulnerabilities

Nipper's PSIRT advisories are counted by their CVEs.

| Device (release) | Nipper | NetAudit (excluding not affected) | Reported by both | Nipper only | NetAudit only |
|---|---|---|---|---|---|
| IOS XE (17.3, release train only) | 212 | 142 | 154 | 58 | 6 |
| NX-OS 7.3(1)D1(1) | 149 | 88 | 87 | 62 | 1 |
| NX-OS 9.2(3) | 0 (no version found) | 46 | 0 | 0 | 46 |
| ASA 9.16(4) | 5 | 58 | 3 | 2 | 55 |
| FortiGate (Terraform template, no version) | 0 | 0 | 0 | 0 | 0 |

"Reported by both" includes 18 IOS XE CVEs that NetAudit lists as Not affected because their required feature is not configured (for example the web UI).

**Why Nipper lists more on IOS XE and NX-OS.** Of the CVEs only Nipper reports, 67 are recorded in NVD with an operating-system entry but **no version**. Nipper reports these against every release. NetAudit does not match them, because the record does not say which releases are affected. Eight more are recorded for other products: IOS XE SD-WAN images, the Catalyst 9800 embedded wireless controller, IOS XR, and an ASA application CPE without a version. The remaining entries list specific releases that do not include the audited one.

**Fixed in NetAudit after this comparison:**

- NX-OS releases written in image form (`9.2.3`) are normalised to `9.2(3)`.
- ASA interim builds (`9.16(4)19`) and NX-OS releases (`7.0(3)I7(9)`) now order correctly.
- NVD version ranges are kept for ASA and NX-OS and accepted on import. A range hit is never reported above "potentially affected", and it asks for confirmation in Cisco's Software Checker.
- An IOS XE configuration that states only the release train (`version 17.3`) is matched against every build of that train, as "potentially affected", with a note asking for the exact build. Previously it got no matches.
- CPE range bounds written with CPE escaping (`9.8\(4\)`) are unescaped.
- Older Nexus CVEs listed under per-model firmware products (`nexus_7000_firmware`, `nexus_5000_firmware`) are now mapped to NX-OS.
- **Fixed before release.** The v2.4 builder change briefly produced ASA and NX-OS ranges that bundle import still refused. An end-to-end test now covers the whole path: build, sign, import, then match.

**Remaining limits:**

- Train-only matches are broad. Add `show version` to the file for exact results.
- CVEs that NVD records without a version are not matched. Cisco's openVuln Software Checker source in the builder resolves those.

## Not adopted (deliberate)

- **Informational inventory**: potentially unused interfaces, DNS lookups, and the post-logon banner.
- **Design or site choices**: OSPF priorities and LSA thresholds, STP root and loop guard, port security, and rules allowing a subnet or a port range. Port ranges are still reported when they include clear-text or administration services.
- **"Interfaces without filtering"**: NetAudit reports this on IOS as informational (CISCO-069). It is not adopted for NX-OS switches or the ASA, because interface ACLs belong at trust boundaries and a routed interface without one is not a weakness in itself.
- **"Classless routing enabled"**: Cisco recommends the default.
- **"User name contains admin"**: a naming preference.
- **"Bad IP options not blocked" on the ASA**: the ASA drops most IP options by default.

## Open items

- Nipper imported only 6 of the 18 files. Reports on the other 12 would extend this comparison to classic IOS, EOS, Junos, PAN-OS and more FortiGate builds.
- Nipper's compliance reports (PCI DSS 4.0, NIST SP 800-171, CMMC Level 1) have no NetAudit counterpart yet. They are planned, built from the public control catalogues.
