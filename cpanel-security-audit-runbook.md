# cPanel / WHM Security Audit — Follow-up Runbook

**Version 3 · All-account review**
**Environment:** AlmaLinux / RHEL-compatible Linux with cPanel/WHM, OpenSSH and Cronie  
The report covers local accounts, cPanel account records, cron spool names and identities found in parsed SSH, cPanel session and cron events. It requires Python 3 (including the RHEL platform Python fallback).

## 1. Safety and authorization

Run only on the affected server, with your IT manager's authorization, from a trusted root terminal (for example, an approved WHM terminal or provider console). Do not re-enable SSH, unsuspend the account, or change authentication settings solely to run this audit.

The accompanying Bash script does not deliberately change configuration, accounts, firewall rules, audit rules, services or packages. It creates a fresh private report directory; collecting information can consume CPU/disk, update access timestamps and generate new audit entries. It does not execute the suspicious script, read files under users' `.ssh` directories or send information over the network.

If you suspect active compromise, prioritize containment and preserving forensic evidence with IT. Do not delete suspicious files, reboot, or perform cleanup before evidence preservation unless your incident-response lead directs otherwise.

## 2. Run the full evidence collector

Transfer `cpanel-security-audit.sh` to the server using an approved method. In a trusted terminal, go to the directory containing that file.

```bash
bash -n cpanel-security-audit.sh
bash cpanel-security-audit.sh --help
```

Choose a date in server local time. The following example looks back 14 days.

```bash
bash cpanel-security-audit.sh --since "14 days ago"
```

For a historical date range, specify both boundaries:

```bash
bash cpanel-security-audit.sh --since "2026-12-15" --until "2026-12-22"
```

An end date in YYYY-MM-DD format includes the full local calendar day (today is capped at collection time). Use a timestamp such as `--until "2026-12-22 12:05:00"` for a precise endpoint. Invalid, future and reversed ranges are rejected before collection. Journal, auditd, parsed cPanel history and selected surviving file metadata honor the window; current accounts, cron definitions, controls and processes do not reconstruct historical state. Retained raw logs and recent login history can cover other dates. The final risk score includes both selected-window observations and current-state indicators.

For subsequent routine checks:

```bash
bash cpanel-security-audit.sh --since "7 days ago"
```

If a check times out, record that gap and, if IT approves the additional workload, rerun with a longer per-check timeout:

```bash
bash cpanel-security-audit.sh --since "7 days ago" --timeout 300
```

The script prints the actual report path on completion. Each run collects into a private directory under `/root`. To move the completed report to an existing directory, including a user-owned home:

```bash
bash cpanel-security-audit.sh --since "7 days ago" --output-dir "/home/user1"
```

The collector verifies checksums before relocating the whole private directory without overwriting other reports. On another filesystem, it copies privately under a trusted ancestor and verifies the copy before publication. If safe relocation cannot be completed, it reports an error and retains the original under `/root`. The destination must exist, be absolute, and contain no symlinks, traversal or .ssh components. The report remains root-owned; the parent owner can rename or remove the directory entry but does not gain permission to read the contents. Do not make reports web-accessible; preserve critical evidence in trusted storage.

| File / directory | Purpose |
|---|---|
| `summary.md` | Preliminary evidence summary for a new incident analysis |
| `checks.tsv` | Exit status of each collection check |
| `evidence/` | Detailed private command outputs and errors |
| `SHA256SUMS` | File hashes for comparison after collection |

Use the exact directory printed by the script (replace the placeholder below):

```bash
cd "/REPLACE-WITH-ACTUAL-REPORT-DIRECTORY"
less summary.md
column -t -s $'\t' checks.tsv
sha256sum -c SHA256SUMS
```

Hash verification checks collected output consistency, not the trustworthiness of a potentially compromised server.

## 3. Quick read-only checks to run independently

These optional commands use server local time. Review the outputs privately.

### A. SSH authentication and SFTP

```bash
# Successful SSH authentications in the last seven days
journalctl -u sshd --since "7 days ago" --no-pager -o short-iso |
  grep -E 'Accepted (publickey|password|keyboard-interactive|hostbased|gssapi-with-mic)'

# Failed password attempts grouped by source address
journalctl -u sshd --since "24 hours ago" --no-pager |
  awk '/Failed password/ {for(i=1;i<NF;i++) if($i=="from"){print $(i+1);break}}' |
  sort | uniq -c | sort -nr | head -20

# On-disk SSH configuration and current service/listeners
sshd -T | grep -E '^(port|permitrootlogin|pubkeyauthentication|passwordauthentication|challengeresponseauthentication|kbdinteractiveauthentication|authenticationmethods|authorizedkeysfile|authorizedkeyscommand|subsystem) '
systemctl show sshd -p ActiveState -p MainPID -p ExecStart
ss -lntup
```


SFTP through OpenSSH uses SSH authentication. Disabling SSH public-key authentication in every applicable configuration context prevents these keys from authenticating via that same daemon, but password/other authentication methods and separate file-transfer services must be checked independently. An accepted SSH authentication does not establish whether a shell, SFTP or another SSH channel was used.

### B. Check all accounts in a selected window

```bash
checkpoint="7 days ago"

# All accepted public keys, regardless of fingerprint or account
journalctl -u sshd --since "$checkpoint" --no-pager -o short-iso |
  grep -F 'Accepted publickey'

# Inventory: count, account, source IP, fingerprint, key type
journalctl -u sshd --since "$checkpoint" --no-pager -o short-iso |
  awk '/Accepted publickey/ {
    for(i=1;i<=NF-5;i++) if($i=="Accepted" && $(i+1)=="publickey" && $(i+2)=="for" && $(i+4)=="from"){
      fp="-"; type="-"
      for(j=i+6;j<=NF;j++) if($j ~ /^(SHA256:|MD5:)/){fp=$j;type=$(j-1);break}
      print $(i+3),$(i+5),fp,type;break
    }
  }' | sort | uniq -c | sort -nr

# All successful SSH authentications (including password logins)
journalctl -u sshd --since "$checkpoint" --no-pager -o short-iso |
  grep -E 'Accepted .* for .* from '

# Cron dispatches and crontab changes for all users
journalctl -u crond --since "$checkpoint" --no-pager -o short-iso |
  grep -E ' CMD | REPLACE | RELOAD | DELETE '

# Current local-user crontabs (review privately, may contain secrets)
for spool in /var/spool/cron/*; do
  [ -f "$spool" ] && [ ! -L "$spool" ] || continue
  user=${spool##*/}
  printf '\n===== %s =====\n' "$user"
  crontab -l -u "$user"
done
# System crontab and timers
cat /etc/crontab
ls -la /etc/cron.d
systemctl list-timers --all --no-pager

ps -eo pid,ppid,uid,user:32,lstart,comm
```

An accepted public key is not necessarily unauthorized: compare all observed fingerprints, users and source IPs against an approved inventory. Shared fingerprints across accounts can be legitimate. The audit also reports missing fingerprints and does not assume that a key not seen in logs is absent from the server. A cPanel suspension flag, disabled login password, or empty crontab on its own is not proof of successful containment. Existing processes or other persistence mechanisms may remain.

### C. Local privilege, audit logging and package integrity

```bash
# Unexpected accounts with UID 0; compare wheel members with IT inventory
awk -F: '$3==0 {print $1, $3, $6}' /etc/passwd
getent group wheel

# Existing audit service status and rules
auditctl -s
auditctl -l

# Account-management events since yesterday
ausearch -m ADD_USER,DEL_USER,USER_MGMT,GRP_MGMT -ts yesterday -i

# Review existing sudo activity
journalctl SYSLOG_IDENTIFIER=sudo --since "7 days ago" --no-pager

# Core package versions and verification
rpm -q openssh-server cronie sudo audit
rpm -V --noscripts openssh-server cronie sudo audit
```

A changed RPM-owned configuration file can be legitimate. Verify differences with IT before treating them as malicious. Prior `/etc/cron.deny` metadata indicated a 2022 change; a repeat verification difference alone does not establish compromise.

### D. cPanel access and suspicious file metadata

Inspect these outputs privately; the raw cPanel logs may contain session IDs, URLs and other sensitive information.

```bash
# All accounts: recent cPanel session creation and purge records
grep -aE ' (NEW|PURGE) ' /usr/local/cpanel/logs/session_log | tail -100

# Recent cPanel management-related requests across all accounts
grep -aiE 'cron|ssh|authkey|importkey|fileman|upload|terminal|token|createacct|modifyacct|suspendacct|unsuspendacct|removeacct' \
  /usr/local/cpanel/logs/access_log | tail -100

# cPanel account inventory with modification timestamps
find /var/cpanel/users -maxdepth 1 -type f -printf '%TY-%Tm-%Td %TH:%TM:%TS %f\n'

# Bounded recent script/configuration metadata sweep across conventional homes
# Does not read contents or descend into .ssh. Some legitimate files will match.
for home in /root /home/* /home[0-9]*/*; do
  [ -d "$home" ] && [ ! -L "$home" ] || continue
  find -P "$home" -xdev -maxdepth 5 \
    \( -name .ssh -o -name 'cpanel-security-audit-*' \) -prune -o \
    -type f \( -newermt '7 days ago' -o -newerct '7 days ago' \) \
    \( -name '*.sh' -o -name '*.php' -o -name '*.py' -o -name '*.pl' \
       -o -name '.cache*' -o -name '.bash*' -o -name '.profile' \
       -o -name '.htaccess' -o -name '.user.ini' \) \
    -printf '%TY-%Tm-%Td %TH:%TM:%TS %u %m %s %p\n'
done

# Current listening services, established connections and enabled services
ss -lntup
ss -ntp state established
systemctl list-unit-files --type=service --state=enabled --no-pager
```

The full collector includes retained rotated logs when available. `NEW` in the cPanel session log indicates session creation, not independently verified authorization. HTTP requests for management functions do not by themselves prove those operations succeeded.

## 4. Interpret the results

| Finding | Suggested escalation |
|---|---|
| Any unapproved key or account authentication (including unfamiliar fingerprints) | Immediate incident-response escalation |
| Unexpected successful root authentication or new UID 0 account | Immediate escalation; validate with authorized administrator inventory |
| Unexpected cron, hidden script or startup file in any account | Validate activity, preserve evidence, investigate persistence |
| Unapproved cPanel sessions or management actions | Investigate account, tokens, and access path |
| Unexpected services, processes, timers, or outbound connections | Investigate and preserve evidence |
| Failed passwords with no accepted events | Review brute-force controls; not proof of account entry |
| Missing logs, unavailable tools, partial outputs | Evidence gap; complete collection before declaring clean |

### Reading the account inventory

Section 2 lists every discovered identity in a Markdown table, including inactive users. Read the column guide below it and check for the separate END INVENTORY marker. The shorter ranked lists elsewhere can omit low-volume activity. Compare every successful login with your approved access records.

- Review flags include a fingerprint shared by accounts, SSH from three or more IPs, ten or more failures, failures and successes in the same window, root SSH, extra UID 0 users, missing local records, and processes or SSH history for currently suspended accounts. These thresholds are triage choices. Current suspension can postdate activity.
- Cron review flags include references to hidden scripts, temporary directories, authorized key files, and downloads piped to a shell. Check the full schedules privately. System cron warnings are grouped separately.
- The home scan uses actual local home paths, including custom homes. It checks recent metadata to depth five, skips shared system roots and symlinks, and stays on one filesystem. REVIEW highlights hidden scripts or executables. Inspect SKIP, GAP and unfinished BEGIN entries. If a timeout interrupts the sweep, later homes can be absent entirely. Compare online coverage against the local account list.
- A dash in the suspension column means no cPanel record. Unset means no explicit flag. SSH counts and successful-source-IP counts use the selected sshd journal; cron counts use the selected crond journal. Section 5 retained rotated-log evidence may overlap or span a different period, so do not add the counts together. New cPanel sessions count selected session-log NEW events (including possessed), not confirmed authorized logins. Running processes and suspension are snapshots; hidden home candidates are in Section 6. Missing logs and failed checks can cause zero counts. Check stderr and collection statuses. Review raw logs locally if any expected events are missing.
- Python analysis and individual collection commands have time limits. Check disk space before running on busy servers. Existing authorized keys are outside scope. No historical account, key or incident date is required.

### Reading the final assessment

The final section uses a transparent 0–100 review-priority score and a separate evidence coverage label. It is a triage aid, not a confirmed compromise verdict. The default urgent SSH rule is one account with at least ten distinct accepted source IPs inside any rolling hour; same-account fingerprint reuse across at least two IPs in that window is also flagged. The default volume rule is more than 30 accepted SSH records in a rolling 24 hours; adjust the limit with `--ssh-daily-threshold` after establishing approved human and automation baselines. Review UTC window timestamps against the selected server-local report range.

Verify successful events against authorized users, deployment credentials, VPN/proxy routing and expected automation. An accepted authentication proves SSH accepted credentials, not that an attacker used them. If an unauthorized acceptance is confirmed, escalate through incident response and preserve evidence before containment. A score of zero and completed commands do not establish that the server is clean; inspect coverage gaps and Sections 1–8, including rotated logs separately.

## 5. Generate the follow-up security analysis

1. Review `summary.md` locally and validate its indicators with the IT manager.
2. Redact sensitive hostnames, source addresses, user details or other internal information as appropriate; use consistent redaction labels so events can still be correlated.
3. Share the reviewed `summary.md` for analysis. Do not share the entire evidence directory, unreviewed logs, session identifiers, tokens, passwords, private keys, or application secrets.
4. If requested, provide only the relevant reviewed excerpts from individual evidence files.

The new incident report can then cover:

- Executive summary and updated incident severity.
- Historical vs. new findings, with dates and evidence.
- Successful logins, root exposure and authentication control status.
- Remaining persistence indicators across cron, timers, services and all available account homes.
- cPanel session and management activity, evidence gaps, containment effectiveness.
- Immediate remediation priorities and further investigation recommendations.


## 6. References

- [OpenSSH source: authentication and key/certificate log formatting](https://github.com/openssh/openssh-portable/blob/master/auth.c)

- [cPanel & WHM: The cPanel & WHM log files](https://docs.cpanel.net/knowledge-base/cpanel-product/the-cpanel-whm-log-files/)
- [Red Hat Enterprise Linux 8: Security hardening — auditing the system](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/auditing-the-system_security-hardening)
- [CISA: Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks)
