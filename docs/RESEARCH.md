# Research behind NetAudit's analysis

Several parts of NetAudit follow methods from published research. This page says which, what was taken from each, and where NetAudit deliberately differs.

## 1. Firewall rule-set anomalies (v2.5)

**Source.** The classification of rule-pair anomalies by Al-Shaer and Hamed ("Firewall Policy Advisor", IEEE IM 2003; "Discovery of Policy Anomalies in Distributed Firewalls", IEEE INFOCOM 2004). Later work uses it widely, for example:
- [Applying static code analysis to firewall policies for the purpose of anomaly detection](https://arxiv.org/abs/1102.1237), arXiv 1102.1237.
- [Paper discussion: Policy Advisor and FIREMAN](https://www.cs.uni-potsdam.de/bs/research/docs/techreports/2014/l14.pdf), University of Potsdam.

The taxonomy defines four anomalies between rules in an ordered rule base:

| Anomaly | Definition | In NetAudit |
|---|---|---|
| Shadowing | An earlier rule, or several earlier rules together, match every packet a later rule matches, with a different action. The later rule's action never applies. | ASA-024, PANOS-019, FGT-014 (Medium) |
| Redundancy | A rule can be removed without changing the policy. Either an earlier rule covers it with the same action, or a later, broader rule with the same action covers it and no rule between them handles that traffic differently. | ASA-025, PANOS-020, FGT-015 (Low) |
| Correlation | Two rules partly overlap with opposite actions. Their order decides the outcome for the overlap. | ASA-032, PANOS-023, FGT-020 (Low), new in v2.5 |
| Generalization | A later, broader rule has the opposite action to an earlier, narrower one. | Counted in the rule-base summary, not reported |

**What v2.5 added.** Before v2.5, NetAudit detected shadowing and redundancy only when a *single* earlier rule covered the later one. It now also detects:

- **Shadowing or redundancy by a combination of earlier rules.** The literature's definition explicitly includes "a combination of rules with higher priority". NetAudit checks the sound case: several earlier rules that each cover the later rule in every dimension except one (source, destination or service), and whose union covers that dimension. Every packet of the later rule is then matched first by one of them. More general multi-dimensional unions are not attempted, so the check can miss cases but never reports a false one.
- **Redundancy to a later rule.** This is the half of the redundancy definition that NetAudit was missing. An earlier rule is reported only when no rule between the two has a different action and could intersect it. An unresolved object name counts as possibly intersecting.
- **Correlation**, as a Low finding, with both rules in the evidence.

**Where NetAudit differs from the textbook definitions, and why:**

- **Generalization is not a finding.** A narrow exception above a broad rule ("deny this host, allow the subnet") is how firewall policies are normally written. Reporting every such pair would bury real issues, so NetAudit only counts generalizations in the rule-base summary.
- **The final catch-all rule is excluded** from later-rule redundancy, generalization and correlation. Every rule is inside a closing `deny ip any any` by definition, and explicit denies above it are usually kept on purpose, for logging or documentation.
- **Unresolved object names never produce a correlation or generalization claim.** These include FQDN objects, user groups and objects that are not defined. Correlation needs certainty that the two rules overlap.
- **Later-rule redundancy warns about side effects.** It is weaker than classic redundancy: the earlier rule *does* match traffic, and removing it moves that traffic to the later rule. The evidence says that the later rule's logging and inspection settings will then apply.
- **The pairwise scan stops at 2,500 rules per rule base.** The scan is quadratic. Bounding-interval checks keep a dense 2,500-rule base to about a second. Beyond the limit, the summary records that the scan was truncated. The single-rule coverage checks still run on up to 4,000 rules.

**Effect on public configurations.** Across the two public corpora (3,367 files), v2.5 changes the results of two files, and both were checked by hand. In one, an ASA FTP entry is newly reported as redundant: a later entry using a web-services group that includes FTP covers it. In the other, a PAN-OS rule is covered by a later, broader allow. The first run also reported a correlation against an IPv4 catch-all (`deny ip any4 any4`). That was a false positive, fixed before release, and a regression test now guards it.

## 2. Vulnerability prioritisation by exploit likelihood (v2.5)

**Sources:**
- Jacobs, Romanosky, Edwards, Roytman et al., [Exploit Prediction Scoring System (EPSS)](https://arxiv.org/abs/1908.04856), arXiv 1908.04856. FIRST publishes daily EPSS scores: the estimated probability that a CVE is exploited in the next 30 days. EPSS v4 was released on 17 March 2025.
- [Vulnerability Management Chaining: An Integrated Framework for Efficient Cybersecurity Risk Prioritization](https://arxiv.org/abs/2506.01220), arXiv 2506.01220. It chains a threat filter (CISA KEV or EPSS ≥ 0.088) with a severity filter (CVSS ≥ 7.0). The paper reports about an 18-fold efficiency gain over CVSS-only prioritisation, keeps most of the coverage, and cuts the urgent workload by about 95%.

**What NetAudit does:**

- **The bundle builder reads EPSS scores.** It takes `--epss-file` (the official `epss_scores-*.csv.gz`, or a mirror CSV with `cve` and `epss` columns) or `--epss` (downloads today's file). Each record keeps the highest EPSS score among its CVEs. If the file has no percentiles, they are computed from the file itself.
- **Every relevant match gets an exploit class:**

  | Class | Rule | Meaning |
  |---|---|---|
  | Critical | known exploited (KEV) and CVSS ≥ 7.0 | fix immediately |
  | High | EPSS ≥ 0.088 and CVSS ≥ 7.0 | schedule soon |
  | Monitor | KEV or EPSS ≥ 0.088, but CVSS below 7.0 | watch for change |
  | Defer | neither signal | normal patch cycle |

  A missing CVSS score is not treated as low; the exploitation signal alone decides.
- **The priority score includes EPSS** (×1.3 at or above the threshold; KEV stays at ×1.5). The class sets a floor on the band: Critical is at least P1 and High at least P2.
- **The dashboard sorts by class, then KEV, then EPSS, then CVSS.** It can filter to "Critical or High". Exports and reports include EPSS, its percentile and the class.

**On the sample configurations**, with the 29 November 2026 bundle, 7 of 429 relevant matches (1.6%) are Critical or High. A CVSS ≥ 7 cut would flag most of them.

**Known limits, from the research itself:**

- **EPSS can miss vulnerabilities that are later exploited.** Studies of KEV entries found many with low EPSS scores before they were added; see [Efficacy of EPSS in High Severity CVEs found in KEV](https://arxiv.org/abs/2411.02618) and [Conflicting Scores, Confusing Signals](https://arxiv.org/abs/2508.13644). This is why KEV membership alone promotes a CVE to Critical. CVE-2025-20333 is an example: it is in KEV with an EPSS of only 0.023.
- **The 0.088 threshold comes from a small validation set** of 90 exploited vulnerabilities, and the paper used EPSS v3. Treat the classes as triage order, not as proof that a deferred CVE is safe.
- **EPSS knows nothing about the device.** NetAudit's feature prerequisite checks and the device's exposure and business criticality are applied separately.
- **Bundles built before v2.5 have no EPSS scores.** For those, the class uses KEV only, and the dashboard says so.

### Extension in v2.6: more evidence of exploitation

This part is NetAudit's own extension, not taken from the paper. It uses public exploit evidence published per CVE in the MIT-licensed [t0sche/cvss-bt](https://github.com/t0sche/cvss-bt) data set: VulnCheck's KEV list, Exploit-DB, Metasploit, Nuclei templates and proofs of concept on GitHub.

- **Known exploited** now means CISA KEV *or* VulnCheck KEV. VulnCheck's list is larger: 122 records in the 29 November bundle, against 97 for CISA.
- **A Metasploit module or a Nuclei template** counts as "likely exploited", alongside EPSS ≥ 0.088. Both are ready-to-run attack tooling.
- **Exploit-DB entries and proofs of concept on GitHub** are shown but do not change the class. Proof-of-concept code is common and often does not work, so promoting on it would bring back the over-flagging the paper set out to remove.

On the sample configurations, this moves three CVEs from Defer to Critical: CVE-2025-20363 on both the ASA and the IOS XE router, and CVE-2024-21620 on the Junos device. All three are known exploited according to VulnCheck. The "fix first" count rises from 7 to 10 of 429 matches.

The content pack's EPSS scores come from the MIT-licensed daily mirror [t0sche/cvss-bt](https://github.com/t0sche/cvss-bt), which republishes FIRST's EPSS scores. When building bundles yourself, prefer the official file from FIRST.

## 3. Software end-of-life (v2.6)

**Source.** [endoflife.date](https://endoflife.date), an MIT-licensed open data project that records vendor release lifecycles. NetAudit uses its product files for Cisco IOS XE, FortiOS and PAN-OS. The data set does not cover classic IOS, NX-OS, ASA, Junos or EOS.

**What NetAudit does:**

- **The builder signs the dates into the bundle.** `intel_builder build --eol` downloads them, or `--eol-dir` reads files you already have. The dates go into the signed bundle manifest, so the check runs offline like everything else.
- **GEN-004 (High)**: the device's release is past the end of vulnerability and security support.
- **GEN-005 (Low)**: maintenance releases have ended, or security support ends within six months.
- **Each finding names the source and the supported releases to move to**, long-term-support releases first.
- **Projected dates are labelled.** Some IOS XE dates are endoflife.date projections from Cisco's release policy, not Cisco end-of-life bulletins. The evidence says which.

On the sample configurations, the IOS XE 17.6 lab router (security support ended 2024-09-30) and the PAN-OS 10.2 sample (ended 2025-08-27) get GEN-004. So do the IOS XE 17.3 routers from the Nipper comparison (ended 2023-09-30).
