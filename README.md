# cPanel Security Audit

A Bash-based, server-wide security audit and evidence collection utility for Linux servers running cPanel & WHM.

The tool helps system administrators identify suspicious authentication, account changes, persistence mechanisms and unusual system activity. It automatically discovers accounts and collects diagnostic evidence across the server, without requiring a predefined username, IP address, SSH fingerprint or incident date.

## Features

| Area | What the audit collects or reviews |
| --- | --- |
| SSH authentication | Successful and failed logins, source IP addresses, authentication methods and observed public-key fingerprints |
| Cross-account activity | Per-account activity counts, shared SSH fingerprints, missing local account records and currently suspended accounts with running processes |
| cPanel / WHM | Account inventory, session creation and purge events, and management-related access-log requests |
| Persistence | User crontabs, system cron definitions, timer inventory, enabled services and recently changed system configuration files |
| Home directories | Metadata for recently modified or changed scripts, executables and hidden files, including eligible custom home paths |
| Privilege and account changes | UID 0 accounts, wheel group membership, account-file metadata, sudo activity and available auditd events |
| Network and system | Listening ports, established connections, running processes, service status and available firewall rules |
| Package integrity | Selected core RPM package versions, verification results and recent package activity |

### All-account review

The account inventory combines identities from local account records, cPanel account records, cron spool names and parsed log activity. Each discovered identity receives a Markdown table row in Section 2 of `summary.md`, including accounts without observed activity. A column guide explains the evidence sources, time windows, snapshot fields and review flags. The `END INVENTORY` marker appears below the table.

Review flags highlight patterns such as:

- A public-key fingerprint observed across multiple accounts.
- Successful root SSH authentication or additional UID 0 accounts.
- Successful SSH authentication from three or more source IPs.
- Ten or more recorded authentication failures, or both failures and successes within the selected window.
- Suspended accounts with running processes or recorded SSH activity.
- Cron entries referencing hidden scripts, temporary directories, authorized-key paths or downloads piped to a shell.

Hidden script or executable candidates are listed separately in Section 6; they are not account-table flags.

These are investigation leads. Legitimate administrative or application activity can match the same indicators.

## Requirements

- AlmaLinux 8 or a compatible RHEL-based Linux environment with cPanel & WHM.
- Bash, GNU core utilities (including `date`, `timeout` and `sha256sum`), and Python 3. The script can also use the RHEL platform Python interpreter when available.
- Root access through an authorized administrative terminal. WHM Terminal or a trusted provider console can be used without enabling SSH solely for the audit.
- Sufficient disk space and access to the server's existing logs.

Individual checks use tools and services such as OpenSSH, systemd, Cronie, auditd, RPM and iproute2 where available. Missing commands, timeouts and collection errors are recorded for review.

## Quick start

Download or clone this repository to a trusted workstation, review the script, and transfer it to the server via an approved method. From an authorized root terminal on the server, navigate to the directory containing the script.

Check its syntax and supported options:

```bash
bash -n cpanel-security-audit.sh
bash cpanel-security-audit.sh --help
```

Run the default seven-day audit:

```bash
bash cpanel-security-audit.sh
```

To investigate a longer period:

```bash
bash cpanel-security-audit.sh --since "14 days ago"
```

To audit December 15 through December 22, including the entire end date (server local time):

```bash
bash cpanel-security-audit.sh --since "2026-12-15" --until "2026-12-22"
```

For an exact incident window, include times:

```bash
bash cpanel-security-audit.sh --since "2026-12-21 11:30:00" --until "2026-12-23 12:05:00"
```

To allow more time for individual checks on a busy server:

```bash
bash cpanel-security-audit.sh --since "7 days ago" --timeout 300
```

To save a completed report in an existing directory other than `/root`, including a user-owned home:

```bash
bash cpanel-security-audit.sh --since "14 days ago" --output-dir "/home/user1"
```

The collector stages the report in `/root`, generates and verifies its checksums, then moves the entire private timestamped directory to the selected parent. It does not overwrite existing reports or grant the destination owner access to evidence. Choose a non-public location; the parent owner can rename or remove the report directory entry.

### Command-line options

| Option | Description | Default |
| --- | --- | --- |
| `--since <date>` | Start of the requested analysis window, using a GNU date expression interpreted in the server's local timezone | `7 days ago` |
| `--until <date>` | End of the analysis window. A date-only YYYY-MM-DD includes the entire end date (today is capped at collection time); a timestamp includes the specified second. | `now` |
| `--output-dir <path>` | Existing absolute destination parent (may be user-owned); no symlinks, traversal or .ssh paths. | `/root` |
| `--timeout <seconds>` | Timeout for each wrapped collection check (10–1800 seconds) | `120` |
| `-h`, `--help` | Show usage information and exit | — |

A date such as `"2026-01-15 00:00:00"` can also be supplied. Without `--until`, the end is captured when the audit starts. Invalid, reversed or future windows are rejected before collection. Both boundaries use the server timezone unless a timestamp supplies an explicit offset; the report shows the resolved local times and offsets. The window applies to journal, auditd, parsed cPanel events and selected surviving file metadata, not current configuration, cron definitions, processes or account state. Some rotated-log collections and recent login history cover other retained records and are labeled separately. The final score combines selected-window activity with current-state indicators and does not reconstruct historical server state.

## Audit output

Each run collects into a separate private directory (mode 0700) under `/root`. With `--output-dir`, the completed and checksum-verified directory is published to the existing destination using an atomic, non-overwriting rename. Destination paths are opened without following symlinks; traversal and .ssh paths are rejected. If the destination is on a separate filesystem, a private temporary copy is made under a trusted ancestor on that filesystem, verified, and then atomically published. If safe relocation is unavailable, the script exits with an error and leaves the original report under `/root`. No existing parent permissions or ownership are changed. The report remains root-owned; a non-root parent owner can rename or remove its directory entry, so use trusted storage for evidence retention. The directory name contains a UTC timestamp and a random suffix.

```text
/root/cpanel-security-audit-<UTC-timestamp>.<random>/
├── summary.md
├── checks.tsv
├── SHA256SUMS
└── evidence/
    ├── *.txt
    └── *.err
```

| Output | Purpose |
| --- | --- |
| `summary.md` | Preliminary security review, account inventory, authentication metrics, persistence candidates and collection status |
| `checks.tsv` | Per-check exit status and collection notes |
| `evidence/` | Detailed private command output, parsed inventories and available error output |
| `SHA256SUMS` | Checksums for collected files to help detect subsequent alterations |

Use the exact output directory printed by the script:

```bash
cd "/REPLACE-WITH-ACTUAL-REPORT-DIRECTORY"
less summary.md
column -t -s $'\t' checks.tsv
sha256sum -c SHA256SUMS
```

Checksum verification confirms file consistency relative to the saved manifest. It cannot establish the trustworthiness of a compromised system or replace forensic chain-of-custody procedures.

## Reviewing findings

1. Read the summary and verify that the account inventory contains the `END INVENTORY` marker.
2. Compare successful authentications, source addresses, fingerprints and account records with your organization's approved access inventory.
3. Investigate suspicious cron entries, hidden executables and unexpected services or processes using the private evidence.
4. Review `checks.tsv`, error files and home-scan `SKIP`, `GAP` or unfinished `BEGIN` entries for collection gaps.
5. Preserve relevant evidence and escalate confirmed or suspected unauthorized activity through your incident-response process.

A zero count may indicate unavailable or incomplete logs. A completed check does not certify a server as secure. See the [security audit runbook](cpanel-security-audit-runbook.md) for additional commands and interpretation guidance.

### Final assessment and risk score

Section 9 is a **review-priority score**, not a probability of compromise or a certificate of security. It lists triggered indicators, observed evidence, points, evidence gaps and recommended actions. The default thresholds are initial heuristics; tune the daily limit based on each server's approved human and automation activity.

- **Urgent review:** score at least 60, or an urgent rule (rapid accepted-IP diversity or an additional UID 0 identity).
- **Review required:** any other scored indicator was observed.
- **Inconclusive:** no scored indicators and evidence coverage is partial or insufficient.
- **No scored indicators observed:** only within checked scope; never a clean bill of health.

The score is capped at 100. Rules contribute points once per report; related rules share category caps so overlapping observations do not multiply the score.

| Rule | Points |
|---|---:|
| At least 10 distinct accepted source IPs for one account in any rolling 60 minutes (configurable) | 60 |
| Same account and logged public-key fingerprint from at least 2 distinct accepted IPs in 60 minutes | 20 (zero extra if rapid-IP rule already triggered) |
| More than 30 accepted SSH records for one account in any rolling 24 hours (configurable) | 15 |
| One logged fingerprint across multiple accounts | 10 |
| Additional local UID 0 identity | 25 (urgent review override) |
| Successful root SSH | 20 (zero extra if additional UID 0 rule triggered) |
| SSH history or running processes associated with currently suspended accounts | 15 |
| Failed and successful SSH records for an account | 10 |
| At least 10 failed SSH records for an account | 5 (zero extra if failure-and-success rule triggered) |
| Cron persistence candidate | 15 |
| Hidden home script or executable candidate | 15 |
| Observed identity without a local account record | 5 |

The rolling windows use parseable selected-window journal timestamps with offsets, not a midnight reset. SSH source-IP counts use accepted authentications; daily volume counts accepted records, not necessarily distinct sessions. Shared keys, VPNs and automation can explain anomalies. A missing fingerprint does not establish reuse; incomplete source data, parse failures or a 250,000-row correlation cap are reported as coverage gaps. Rotated logs are not combined with journal counts. The script does not establish malicious access or take remediation action.

Example with a higher volume threshold for a known busy server:

```bash
bash cpanel-security-audit.sh --since "7 days ago" --ssh-hourly-ip-threshold 10 --ssh-daily-threshold 60
```

## Safety and privacy

The collector is designed for defensive security investigations and should only be run on systems you are authorized to administer.

- It creates a private report directory and does not deliberately change authentication settings, accounts, firewall rules, audit rules, packages or services.
- It does not execute discovered suspicious files, perform automatic remediation or upload evidence.
- Files inside users' `.ssh` directories and generated report directories under the default and selected output parents are excluded from home metadata collection. Existing audit records may still contain authorized-key path references.
- The checks may consume CPU and disk resources, update access timestamps or generate new audit entries.
- Preserve evidence before deleting suspicious files or changing a potentially compromised server, in accordance with your organization's incident-response procedures.

**Never commit generated audit reports, raw logs, session identifiers, credentials, tokens or production evidence to a public repository.** Review and redact the summary before sharing it.

## Limitations

- Log retention, log format differences, missing utilities and audit configuration determine the evidence available.
- Successful SSH authentication alone does not identify whether the connection was used for a shell, SFTP or another SSH channel.
- The home scan is bounded to five levels including the home directory, stays on one filesystem, skips symlink and certain shared system paths, and reviews recent metadata. It does not inspect all file contents.
- SSH fingerprints are extracted from available authentication logs. The tool does not inventory unused authorized keys or establish key ownership.
- Threshold-based flags can produce false positives. Compare findings against your authorized users, expected schedules and access history.
- This is a point-in-time triage utility. It does not replace a full forensic acquisition, malware scan, vulnerability assessment or independent compromise investigation.

The script has passed Bash syntax validation and simulated multi-account tests. The account-summary regression tests use synthetic evidence and do not run the privileged collector. Run `python3 -B -m unittest discover -s tests -v`; the rendered GitHub-flavored Markdown check also runs when Pandoc is installed. Production compatibility and detection coverage still require validation on the target environment.

## Repository contents

```text
.
├── README.md
├── cpanel-security-audit.sh
├── cpanel-security-audit-runbook.md
└── tests/
    ├── test_account_summary.py
    ├── test_final_assessment.py
    ├── test_date_range.py
    └── test_output_dir.py
```

- [Audit script](cpanel-security-audit.sh) — Automated collection and summary generation.
- [Runbook](cpanel-security-audit-runbook.md) — Manual checks, operating procedures and result interpretation.

## Contributing

When proposing changes, include sanitized, synthetic log examples and expected output. Keep account discovery general, preserve the collector's read-only intent, and avoid introducing hardcoded incident identifiers or exposing production data.

For sensitive findings or vulnerabilities, contact the repository maintainer privately.
