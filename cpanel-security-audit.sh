#!/usr/bin/env bash
# Read-only diagnostic collector for AlmaLinux/RHEL 8 + cPanel/WHM.
# Writes output only in a new private /root directory; no uploads.
# All-account audit v3. No incident-specific filters.
set -uo pipefail
export LC_ALL=C
umask 077

SINCE='7 days ago'
LIMIT=120

usage() {
  cat <<'HELP'
Usage: bash cpanel-security-audit.sh [--since "7 days ago"] [--timeout 120]
Run as an authorized root administrator on the affected server.
--since     GNU date expression, interpreted in the server timezone.
--timeout   Maximum seconds per check (10–1800).
Output: /root/cpanel-security-audit-<UTC timestamp>.<random>/
  summary.md     Review and redact before sharing for follow-up analysis.
  evidence/      Private command outputs; do NOT upload unreviewed.
  checks.tsv     Check exit statuses (including errors and missing tools).
No service/config/account changes, package installs, network uploads,
or reads of files under any user's .ssh directory. Existing audit logs may
contain references to .ssh or other sensitive data.
HELP
}

while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --since) (($# >= 2)) || { usage >&2; exit 2; }; SINCE=$2; shift 2 ;;
    --timeout) (($# >= 2)) || { usage >&2; exit 2; }; LIMIT=$2; shift 2 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[[ $LIMIT =~ ^[0-9]+$ ]] && (( 10#$LIMIT >= 10 && 10#$LIMIT <= 1800 )) ||
  { echo 'Invalid timeout (expected 10–1800 seconds).' >&2; exit 2; }
LIMIT=$((10#$LIMIT))
[[ $EUID -eq 0 ]] || { echo 'Use an authorized root terminal.' >&2; exit 1; }
command -v timeout >/dev/null || { echo 'GNU timeout required.' >&2; exit 1; }
PYTHON=$(command -v python3 || printf /usr/libexec/platform-python)
[[ -x "$PYTHON" ]] || { echo "Python 3 required for account analysis" >&2; exit 1; }

START_EPOCH=$(date -d "$SINCE" +%s) || exit 2
END_EPOCH=$(date +%s)
(( START_EPOCH <= END_EPOCH )) || { echo 'Start time is in the future.' >&2; exit 2; }
START=$(date -d "@$START_EPOCH" '+%F %T')
END=$(date -d "@$END_EPOCH" '+%F %T')
ADATE=$(date -d "@$START_EPOCH" +%m/%d/%y)
ATIME=$(date -d "@$START_EPOCH" +%T)
EDATE=$(date -d "@$END_EPOCH" +%m/%d/%y)
ETIME=$(date -d "@$END_EPOCH" +%T)

OUT=$(mktemp -d "/root/cpanel-security-audit-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") || exit 1
E="$OUT/evidence"
mkdir -m 700 "$E" || exit 1
STATUS="$OUT/checks.tsv"
printf 'check\texit_code\tnote\n' > "$STATUS"

capture() {
  local label=$1 rc note; shift
  printf 'Checking %s ...\n' "$label" >&2
  if ! command -v "$1" >/dev/null 2>&1; then
    : > "$E/$label.txt"
    printf 'Missing tool: %s\n' "$1" > "$E/$label.err"
    printf '%s\t127\tmissing tool\n' "$label" >> "$STATUS"
    return 0
  fi
  # Per-check timeout and regular output file size limit (approximately 100 MiB
  # on Bash with default 1024-byte blocks). A limited/failed check is NOT clean.
  if (ulimit -f 102400; timeout --kill-after=5s "${LIMIT}s" "$@") \
       > "$E/$label.txt" 2> "$E/$label.err"; then rc=0; else rc=$?; fi
  case "$rc" in
    0) note='completed' ;;
    1) note='nonzero; inspect (may mean no matches or RPM differences)' ;;
    124|137|153) note='timeout or resource limit; output may be incomplete' ;;
    *) note='nonzero; inspect stderr and output' ;;
  esac
  printf '%s\t%s\t%s\n' "$label" "$rc" "$note" >> "$STATUS"
}

skip() {
  printf '%s\tNA\t%s\n' "$1" "$2" >> "$STATUS"
  : > "$E/$1.txt"
}

# Snapshot and access
capture os_release cat /etc/os-release
capture kernel uname -r
capture cpanel_version cat /usr/local/cpanel/version
capture uptime uptime
capture disk_usage df -hT
capture boot_history journalctl --list-boots --no-pager
capture ssh_journal journalctl -u sshd --since "$START" --until "$END" --no-pager -o short-iso
capture cron_journal journalctl -u crond --since "$START" --until "$END" --no-pager -o short-iso
capture sudo_journal journalctl SYSLOG_IDENTIFIER=sudo --since "$START" --until "$END" --no-pager -o short-iso
capture ftp_journal journalctl -u pure-ftpd -u proftpd -u vsftpd --since "$START" --until "$END" --no-pager -o short-iso
capture cpanel_journal journalctl -u cpanel --since "$START" --until "$END" --no-pager -o short-iso

capture ssh_effective sshd -T
capture ssh_service systemctl show sshd -p MainPID -p ExecStart -p FragmentPath -p DropInPaths -p ActiveState
capture cron_service systemctl show crond -p MainPID -p ExecStart -p FragmentPath -p DropInPaths -p ActiveState
capture listeners ss -lntup
capture established ss -ntp state established
capture processes ps -eo pid,ppid,uid,user:32,lstart,comm
capture current_users who
capture last_logins last -ai -n 100
capture local_accounts awk -F: '{printf "%s uid=%s gid=%s home=%s shell=%s\n",$1,$3,$4,$6,$7}' /etc/passwd
capture uid_zero awk -F: '$3==0 {print $1,$3,$6}' /etc/passwd
capture process_uids ps -eo uid=
capture admin_groups getent group wheel
capture cpanel_account_inventory find /var/cpanel/users -maxdepth 1 -type f -printf '%TY-%Tm-%Td %TH:%TM:%TS %f\n'
capture account_file_metadata stat /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers
capture sudoers_metadata find /etc/sudoers.d -maxdepth 1 -type f -printf '%TY-%Tm-%Td %TH:%TM:%TS %u %m %p\n' 

# Auditd: existing records and current rules only; never modify rules.
capture audit_status auditctl -s
capture audit_rules auditctl -l
capture audit_logins ausearch -m USER_LOGIN -ts "$ADATE" "$ATIME" -te "$EDATE" "$ETIME" -i
capture audit_account_changes ausearch -m ADD_USER,DEL_USER,USER_MGMT,GRP_MGMT -ts "$ADATE" "$ATIME" -te "$EDATE" "$ETIME" -i
capture audit_cron_spool ausearch -k cron_spool_changes -ts "$ADATE" "$ATIME" -te "$EDATE" "$ETIME" -i

# Persistence: metadata; no file execution and no home .ssh enumeration.
capture cron_paths ls -ld /var/spool/cron /etc/crontab /etc/cron.d /etc/cron.deny
capture cron_files find /var/spool/cron /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -maxdepth 1 -printf '%TY-%Tm-%Td %TH:%TM:%TS %u %g %m %p\n'
capture user_crontabs bash -c '
  rc=0
  while IFS=: read -r u p uid gid info home shell; do
    if [[ -f "/var/spool/cron/$u" && ! -L "/var/spool/cron/$u" ]]; then
      printf "\n===== %s =====\n" "$u"
      crontab -l -u "$u" || { printf "[unable to list %s]\n" "$u"; rc=1; }
    fi
  done < /etc/passwd
  exit "$rc"
'
# Collect scheduling definitions (not the contents of periodic scripts).
capture system_crontabs bash -c '
  shopt -s nullglob
  rc=0
  for p in /etc/crontab /etc/anacrontab /etc/cron.d/*; do
    if [[ -f "$p" && ! -L "$p" ]]; then
      printf "\n===== %s =====\n" "$p"
      cat -- "$p" || rc=1
    fi
  done
  exit "$rc"
'
capture timers systemctl list-timers --all --no-pager
capture enabled_services systemctl list-unit-files --type=service --state=enabled --no-pager
capture recent_system_files find /etc/systemd/system /etc/cron.d /var/spool/cron -xdev -type f -newermt "$START" -printf '%TY-%Tm-%Td %TH:%TM:%TS %u %m %p\n'

capture recent_home_indicators "$PYTHON" -I -c 'import os,sys,re,stat
from pathlib import Path
start=int(sys.argv[1])
seen=set()
for line in Path('"'"'/etc/passwd'"'"').read_text(errors='"'"'replace'"'"').splitlines():
    f=line.split('"'"':'"'"')
    if len(f)!=7: continue
    u,home=f[0],f[5]
    def emit(msg): print(u,msg,flush=True)
    if (not os.path.isabs(home) or home in ('"'"'/'"'"','"'"'/proc'"'"','"'"'/sys'"'"','"'"'/dev'"'"','"'"'/run'"'"','"'"'/var'"'"','"'"'/usr'"'"','"'"'/etc'"'"','"'"'/home'"'"','"'"'/tmp'"'"','"'"'/opt'"'"','"'"'/srv'"'"')
        or home.startswith(('"'"'/proc/'"'"','"'"'/sys/'"'"','"'"'/dev/'"'"','"'"'/run/'"'"')) or '"'"'.ssh'"'"' in home.split('"'"'/'"'"') or os.path.realpath(home)!=home):
        emit('"'"'SKIP unsafe, shared or symlink path'"'"'); continue
    if home in seen: emit('"'"'SKIP duplicate home'"'"'); continue
    try: device=os.stat(home).st_dev
    except OSError: emit('"'"'SKIP unavailable home'"'"'); continue
    seen.add(home)
    emit('"'"'BEGIN'"'"')
    def err(e): emit('"'"'GAP '"'"'+ascii(e.filename))
    n=0
    for root,dirs,files in os.walk(home,onerror=err,followlinks=False):
        keep=[]
        if len(Path(root).parts)-len(Path(home).parts)<4:
            for d in dirs:
                if d=='"'"'.ssh'"'"' or (root=='"'"'/root'"'"' and d.startswith('"'"'cpanel-security-audit-'"'"')): continue
                try:
                    s=os.lstat(os.path.join(root,d))
                    if stat.S_ISDIR(s.st_mode) and s.st_dev==device: keep.append(d)
                except OSError as e: err(e)
        dirs[:]=keep
        for name in files:
            if name=='"'"'.ssh'"'"': continue
            path=os.path.join(root,name)
            try: s=os.lstat(path)
            except OSError as e: err(e); continue
            if not stat.S_ISREG(s.st_mode) or max(s.st_mtime,s.st_ctime)<start: continue
            if not (s.st_mode & 0o111 or re.search(r'"'"'\.(sh|bash|php\d*|phtml|py|pl|timer|service)$|^\.'"'"',name,re.I)): continue
            n+=1
            review=(name.startswith('"'"'.'"'"') and (s.st_mode & 0o111 or re.search(r'"'"'\.(sh|bash|php\d*|phtml|py|pl)$'"'"',name,re.I)))
            print(u,'"'"'REVIEW'"'"' if review else '"'"'recent'"'"',int(s.st_mtime),int(s.st_ctime),s.st_uid,oct(s.st_mode & 0o7777),ascii(path))
    emit('"'"'END '"'"'+str(n))
' "$START_EPOCH"
# Package/configuration checks (no package scripts, upgrades, or network access).
capture core_package_versions rpm -q openssh-server cronie sudo audit glibc kernel
capture recent_packages rpm -qa --last
capture core_package_verify rpm -V --noscripts openssh-server cronie sudo audit
capture selinux getenforce
if command -v nft >/dev/null 2>&1; then
  capture nft_rules nft list ruleset
else
  skip nft_rules 'nft unavailable'
fi
if command -v iptables-save >/dev/null 2>&1; then
  capture iptables_rules iptables-save
else
  skip iptables_rules 'iptables-save unavailable'
fi

# cPanel and rotated traditional security logs. Matching records only (not date
# filtered: label them as ALL retained matching records). Raw results remain local.
shopt -s nullglob
for kind in access_log session_log login_log api_log; do
  files=(/usr/local/cpanel/logs/"$kind"* /usr/local/cpanel/logs/archive/"$kind"*)
  if (( ${#files[@]} )); then
    case "$kind" in
      session_log) capture "cpanel_$kind" zgrep -ahE ' (NEW|PURGE) ' -- "${files[@]}" ;;
      access_log) capture "cpanel_$kind" zgrep -ahiE 'cron|ssh|authkey|importkey|fileman|upload|terminal|token|login|session|passwd|password|createacct|modifyacct|suspendacct|unsuspendacct|removeacct' -- "${files[@]}" ;;
      *) capture "cpanel_$kind" zgrep -ahE '.' -- "${files[@]}" ;;
    esac
  else
    skip "cpanel_$kind" 'no matching log files found'
  fi
done
files=(/var/log/secure*)
if (( ${#files[@]} )); then
  capture secure_auth_events zgrep -ahE "Accepted |Failed publickey|Partial publickey|Failed password" -- "${files[@]}"
  capture secure_account_events zgrep -ahE 'useradd|userdel|usermod|groupadd|groupdel|sudo:.*COMMAND=' -- "${files[@]}"
else
  skip secure_auth_events 'no secure log files found'
  skip secure_account_events 'no secure log files found'
fi
files=(/var/log/cron*)
if (( ${#files[@]} )); then
  capture rotated_cron_matches zgrep -ahE ' CMD | REPLACE | RELOAD | DELETE ' -- "${files[@]}"
else
  skip rotated_cron_matches 'no cron log files found'
fi

# All retained audit path records containing recognizable authorized-key paths.
# This reads audit logs, never the key files. Encoded paths and absent audit
# rules may hide changes; matches are not necessarily write or success events.
files=(/var/log/audit/audit.log*)
if (( ${#files[@]} )); then
  capture audit_key_path_mentions zgrep -ahE 'type=PATH.*authorized_keys(2)?([^[:alnum:]_]|$)' -- "${files[@]}"
else
  skip audit_key_path_mentions 'no audit log files found'
fi

# Parse timestamped, filtered cPanel records using explicit offsets. Never
# print session IDs, raw URLs, query parameters or user-agent strings.
capture cpanel_window "$PYTHON" -I -c '
import sys, re, datetime as dt, collections, ipaddress
start, end = map(int, sys.argv[1:3])
session_path, access_path = sys.argv[3:5]
counts = collections.Counter()
ips = collections.Counter()
access_accounts = collections.Counter()
for label, path in (("session", session_path), ("access", access_path)):
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            r = re.search(r"\[([^\]]+)\]", line)
            if not r:
                counts[(label,"unparsed timestamp")] += 1
                continue
            timestamp = None
            for fmt in ("%Y-%m-%d %H:%M:%S %z", "%d/%m/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S %z"):
                try:
                    timestamp = dt.datetime.strptime(r.group(1), fmt).timestamp()
                    break
                except ValueError:
                    pass
            if timestamp is None:
                counts[(label,"unparsed timestamp")] += 1
                continue
            if not start <= timestamp <= end:
                continue
            windows = ["selected"]
            if label == "session":
                m = re.search(r"\s(\S+)\s(NEW|PURGE)\s([A-Za-z0-9_.@-]+):", line)
                if not m:
                    counts[(label,"unparsed event")] += 1
                    continue
                source, event, account = m.groups()
                description = account + " " + event
                if event == "NEW" and "possessed=1" in line:
                    description += " (possessed)"
                for window in windows:
                    counts[(window,description)] += 1
                    if event == "NEW":
                        try:
                            source = str(ipaddress.ip_address(source))
                            ips[(window,account,source)] += 1
                        except ValueError:
                            pass
            else:
                m = re.search(r"\x22(?:GET|POST|PUT|DELETE|PATCH|HEAD) ([^ ]+)", line, re.I)
                if not m:
                    counts[(label,"unparsed event")] += 1
                    continue
                request = m.group(1).lower()
                auth_user = re.match(r"^\S+\s+\S+\s+([A-Za-z0-9_.@-]+)\s+\[", line)
                account = auth_user.group(1) if auth_user and auth_user.group(1) != "-" else "unidentified"
                categories = [name for name, pattern in (
                    ("cron", "cron"),
                    ("SSH key", "ssh|authkey|importkey"),
                    ("file operations", "fileman|upload"),
                    ("terminal", "terminal"),
                    ("token", "token"),
                    ("account management", "passwd|password|createacct|modifyacct|suspendacct|unsuspendacct|removeacct"),
                    ("login/session", "login|session"),
                ) if re.search(pattern, request)]
                for window in windows:
                    for category in categories or ["other"]:
                        counts[(window,"access request: "+category)] += 1
                        access_accounts[(window,account,category)] += 1
print("Observed categories; NEW is session creation, not verified authorized login; request category is not operation success.")
for k,v in sorted(counts.items()):
    print(" | ".join(k), ":", v)
print("\nTop NEW-session source addresses (maximum 40 groups):")
for (window, account, ip), n in ips.most_common(40):
    print(window, account, ip, n)
print("\nTop management request categories by logged account (maximum 60 groups):")
for (window, account, category), n in access_accounts.most_common(60):
    print(window, account, category, n)
' "$START_EPOCH" "$END_EPOCH" "$E/cpanel_session_log.txt" "$E/cpanel_access_log.txt"

# Build a minimized summary. Counts are against the selected journal outputs
# only; retained rotated log matches are separate and may duplicate the journal.
rc_for() { awk -F '\t' -v f="$1" '$1==f {print $2; exit}' "$STATUS"; }
count() { grep -cE -- "$2" "$E/$1.txt" 2>/dev/null || true; }
observed() {
  local check=$1 value=$2 rc
  rc=$(rc_for "$check")
  if [[ "$rc" = 0 ]]; then printf '%s' "$value"; else printf 'Unavailable/partial (observed %s; exit %s)' "$value" "${rc:-?}"; fi
}
accepted_rows() {
  awk '/Accepted / {
    for(i=1;i<=NF-5;i++) if($i=="Accepted" && $(i+2)=="for" && $(i+4)=="from") {
      fp="-"; type="-";
      # The first fingerprint is the authenticated key; certificate logs may
      # also include a later CA fingerprint.
      for(j=i+6;j<=NF;j++) if($j ~ /^(SHA256:|MD5:)/) {fp=$j; type=$(j-1); break}
      printf "%s %s %s %s %s %s\n",$1,$(i+1),$(i+3),$(i+5),fp,type; break;
    }
  }' "$E/$1.txt"
}
accepted_rows ssh_journal > "$E/ssh_accepted_parsed.txt"
# Count observed keys dynamically, across every account and source IP.
key_inventory() {
  awk '$2=="publickey" {print $3,$4,$5,$6}' "$1" | sort | uniq -c | sort -nr
}
key_inventory "$E/ssh_accepted_parsed.txt" > "$E/ssh_key_inventory.txt"
awk '$2=="publickey" && $5!="-" {print $5,$3}' "$E/ssh_accepted_parsed.txt" |
  sort -u | awk '{n[$1]++; users[$1]=(users[$1]?users[$1] " ":"") $2} END {for(k in n) if(n[k]>1) print n[k],k,users[k]}' |
  sort -nr > "$E/multi_account_keys.txt"
distinct_keys() {
  awk '$2=="publickey" && $5!="-" {print $5}' "$1" | sort -u | wc -l | tr -d " "
}
cron_users() {
  awk '/CROND.* CMD / {if (match($0,/\([^()]+\) CMD /)) print substr($0,RSTART+1,RLENGTH-7)}' "$1" |
    sort | uniq -c | sort -nr
}
cron_users "$E/cron_journal.txt" > "$E/cron_users.txt"
capture account_review "$PYTHON" -I -c 'import os,sys,re,stat,time
from collections import defaultdict,Counter
from pathlib import Path
base=Path(sys.argv[1])
start=int(sys.argv[2])
panel=Path('"'"'/var/cpanel/users'"'"')
users={}
for line in Path('"'"'/etc/passwd'"'"').read_text(errors='"'"'replace'"'"').splitlines():
    f=line.split('"'"':'"'"')
    if len(f)==7: users[f[0]]=(f[2],f[5])
def names(directory):
    try: return set(os.listdir(str(directory)))
    except OSError as exc:
        print('"'"'Inventory gap'"'"',directory,exc,file=sys.stderr)
        return set()
cp=names(panel)
spool=names('"'"'/var/spool/cron'"'"')
def lines(name):
    with (base/(name+'"'"'.txt'"'"')).open(errors='"'"'replace'"'"') as fh:
        for row in fh: yield row.rstrip()
counts=defaultdict(Counter)
sources=defaultdict(set)
keys=defaultdict(set)
flags=defaultdict(set)
for row in lines('"'"'ssh_accepted_parsed'"'"'):
    f=row.split()
    if len(f)<5: continue
    _,method,u,ip,fp=f[:5]
    counts[u]['"'"'ssh'"'"']+=1
    sources[u].add(ip)
    if method=='"'"'publickey'"'"' and fp!='"'"'-'"'"': keys[fp].add(u)
    if u=='"'"'root'"'"': flags[u].add('"'"'root SSH'"'"')
for fp,group in keys.items():
    if len(group)>1:
        for u in group: flags[u].add('"'"'shared fingerprint'"'"')
for row in lines('"'"'ssh_journal'"'"'):
    m=re.search(r'"'"'Failed (?:password|publickey) for (?!invalid user )(\S+) from '"'"',row)
    if m: counts[m[1]]['"'"'fail'"'"']+=1
for row in lines('"'"'cpanel_window'"'"'):
    m=re.match(r'"'"'selected \| ([\w.@-]+) NEW(?: \(possessed\))? : (\d+)$'"'"',row)
    if m: counts[m[1]]['"'"'panel'"'"']+=int(m[2])
for row in lines('"'"'cron_journal'"'"'):
    m=re.search(r'"'"'\(([^()]+)\) CMD '"'"',row)
    if m: counts[m[1]]['"'"'cron'"'"']+=1
for row in lines('"'"'process_uids'"'"'):
    if row.strip().isdigit(): counts['"'"'#'"'"'+row.strip()]['"'"'proc'"'"']+=1
def suspicious(row):
    return re.search(r'"'"'/\.[^/\s]+\.(sh|py|pl|php|bash)\b|/(?:tmp|var/tmp|dev/shm)/|(?:curl|wget)\b.*\|\s*(?:/bin/)?(?:ba)?sh\b|authorized_keys'"'"',row,re.I)
u=None
for row in lines('"'"'user_crontabs'"'"'):
    if row.startswith('"'"'===== '"'"') and len(row.split())>=2: u=row.split()[1]
    elif u and row.strip() and not row.lstrip().startswith('"'"'#'"'"') and suspicious(row): flags[u].add('"'"'review cron'"'"')
for row in lines('"'"'system_crontabs'"'"'):
    if not row.lstrip().startswith('"'"'#'"'"') and suspicious(row): flags['"'"'system-cron'"'"'].add('"'"'review system cron'"'"')
def safe(value): return re.sub(r'"'"'[^a-zA-Z0-9_@.+:/ -]'"'"','"'"'?'"'"',str(value))
def status(u):
    if u not in cp: return '"'"'-'"'"'
    try:
        f=panel/u
        if not stat.S_ISREG(f.lstat().st_mode): return '"'"'unreadable'"'"'
        with f.open(errors='"'"'replace'"'"') as fh:
            for line in fh:
                if line.startswith('"'"'SUSPENDED='"'"'): return safe(line.strip().split('"'"'='"'"',1)[1])
        return '"'"'unset'"'"'
    except OSError: return '"'"'unreadable'"'"'
allusers=sorted(set(users)|cp|spool|{u for u in counts if not u.startswith('"'"'#'"'"')}|set(flags))
metadata={}
for u in allusers:
    uid,home=users.get(u,('"'"''"'"','"'"''"'"'))
    c=counts[u]
    c['"'"'proc'"'"']=counts['"'"'#'"'"'+uid]['"'"'proc'"'"']
    sus=status(u)
    if uid=='"'"'0'"'"' and u!='"'"'root'"'"': flags[u].add('"'"'extra UID 0'"'"')
    if not uid and u!='"'"'system-cron'"'"': flags[u].add('"'"'missing local user'"'"')
    if c['"'"'ssh'"'"'] and sus=='"'"'1'"'"': flags[u].add('"'"'SSH in window, suspended now'"'"')
    if sus=='"'"'1'"'"' and c['"'"'proc'"'"']: flags[u].add('"'"'suspended with processes'"'"')
    if len(sources[u])>=3: flags[u].add('"'"'3+ SSH IPs'"'"')
    if c['"'"'fail'"'"']>=10: flags[u].add('"'"'10+ failures'"'"')
    if c['"'"'ssh'"'"'] and c['"'"'fail'"'"']: flags[u].add('"'"'failures and success'"'"')
    metadata[u]=(uid,home,sus)
print('"'"'Account inventory and review signals. Counts reflect available evidence only. Check source errors below.'"'"')
print('"'"'user | UID | cPanel suspended | SSH OK | failed | SSH IPs | panel NEW | cron runs | processes | review'"'"')
for u in allusers:
    c=counts[u]
    uid,home,sus=metadata[u]
    print(safe(u),uid or '"'"'-'"'"',sus,c['"'"'ssh'"'"'],c['"'"'fail'"'"'],len(sources[u]),c['"'"'panel'"'"'],c['"'"'cron'"'"'],c['"'"'proc'"'"'],'"'"', '"'"'.join(sorted(flags[u])) or '"'"'-'"'"',sep='"'"' | '"'"')
print('"'"'END INVENTORY'"'"',flush=True)
' "$E" "$START_EPOCH"

# Render only the structured account rows; keep the raw evidence unchanged.
render_account_review() {
  local render_rc=0
  printf '\n## 2. All discovered accounts\n\nReview flags are investigation leads, not verdicts. Zero means no events observed in available evidence, not proof of safety. Check collection status and coverage.\n\n'
  awk -F ' [|] ' '
    $0 == "Account inventory and review signals. Counts reflect available evidence only. Check source errors below." { next }
    $0 == "user | UID | cPanel suspended | SSH OK | failed | SSH IPs | panel NEW | cron runs | processes | review" && !header && !done {
      header=1
      print "| Account | UID | cPanel suspended | SSH successes | SSH failures | SSH source IPs | New cPanel sessions | Cron dispatches | Running processes | Review flags |"
      print "|------|-----|------------------|--------|--------|---------|-----------|-----------|-----------|--------|"
      next
    }
    $0 == "END INVENTORY" && header && !done { done=1; next }
    header && !done && NF==10 && ($2=="-" || $2 ~ /^[0-9]+$/) &&
      $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && $6 ~ /^[0-9]+$/ &&
      $7 ~ /^[0-9]+$/ && $8 ~ /^[0-9]+$/ && $9 ~ /^[0-9]+$/ {
      # Account and suspension text came through the collector sanitizer.
      # Code spans preserve literal underscores and other Markdown syntax.
      printf "| `%s` | %s | `%s` | %s | %s | %s | %s | %s | %s | %s |\n",$1,$2,$3,$4,$5,$6,$7,$8,$9,$10
      rows++
      next
    }
    { malformed=1 }
    END {
      if (!header) print "_Account inventory header unavailable._"
      else if (!rows) print "\n_No account rows were observed._"
      if (done) print "\nInventory marker: `END INVENTORY`"
      if (malformed) print "\n**One or more unexpected account inventory lines were omitted. Check the private raw evidence.**"
      if (!header || !done || malformed || !rows) exit 1
    }
  ' "$E/account_review.txt" || render_rc=$?
  if [[ $(rc_for account_review) != 0 ]] || (( render_rc != 0 )); then
    printf '\n**INCOMPLETE account review. Inspect account_review.err, account_review.txt and checks.tsv.**\n'
  fi
  cat <<'ACCOUNT_LEGEND'

### Account column guide

| Column | What it means |
|---|---|
| Account | Discovered local/cPanel account, cron owner or identity observed in parsed evidence; an inactive account can still appear. |
| UID | Local numeric Linux user ID; UID 0 is root-equivalent and - means no local account record was found. |
| cPanel suspended | Current cPanel suspension flag: 1 = suspended, 0 = not suspended, unset = no explicit flag, unreadable = record unavailable, - = no cPanel record found. This is a snapshot, not the account state at the time of an older event. |
| SSH successes | Accepted SSH authentication records parsed from the selected-window sshd journal; success is not proof the access was authorized. |
| SSH failures | Failed password or public-key authentication records for named, non-invalid-user entries in the selected-window sshd journal. Invalid-user attempts are not included in these account counts. |
| SSH source IPs | Number of distinct source addresses in the account's parsed successful SSH authentications, not failed attempts. |
| New cPanel sessions | Count of selected-window cPanel session-log NEW events, including events flagged possessed. Session creation is not proof of a distinct, successful or authorized login; duplicates may exist. |
| Cron dispatches | Matching CROND CMD dispatch records for the account in the selected-window cron journal; not proof a job completed successfully. |
| Running processes | Process count by local UID at collection time; usernames sharing a UID can show the same count. |
| Review flags | Heuristic account signals requiring manual investigation; - means no observed flag, not a clean verdict. |

SSH and cron counts here are journal-based; retained rotated-log matches in Section 5 are separate evidence and may overlap or cover a different window. Do not add those counts together. Hidden home-file candidates are reported separately in Section 6.
ACCOUNT_LEGEND
}

S="$OUT/summary.md"
{
  printf '# cPanel security audit evidence summary\n\n'
  printf '**Collected:** %s (server local)\n\n' "$(date '+%F %T %z')"
  printf '**Window:** %s to %s (server local)\n\n' "$START" "$END"
  printf '**Scope:** Server-wide; local and cPanel accounts plus observed log identities.\n\n'
  printf '> Preliminary evidence only. Zero observed events is not proof of safety. Retention, incomplete checks, alternate daemons and legitimate authorization must be verified. Review/redact before sharing. Raw evidence stays private.\n\n'
  printf '## 1. Selected-window journal metrics\n\n| Metric | Count |\n|---|---:|\n'
  printf '| Accepted SSH authentication | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Accepted ')")"
  printf '| Accepted publickey | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Accepted publickey')")"
  printf '| Accepted root authentication | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Accepted .* for root from ')")"
  printf '| Failed SSH passwords | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Failed password')")"
  printf '| Failed root passwords | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Failed password for root from ')")"
  printf '| PAM-hulk denial entries | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Brute force detection active|550 LOGIN DENIED')")"
  printf '| Distinct logged public-key fingerprints (all users) | %s |\n' "$(observed ssh_journal "$(distinct_keys "$E/ssh_accepted_parsed.txt")")"
  printf '| Logged publickey acceptances without parsed fingerprint | %s |\n' "$(observed ssh_journal "$(awk '$2=="publickey" && $5=="-" {n++} END {print n+0}' "$E/ssh_accepted_parsed.txt")")"
  printf '| Failed publickey entries | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Failed publickey')")"
  printf '| Partial publickey authentication entries | %s |\n' "$(observed ssh_journal "$(count ssh_journal 'Partial publickey')")"
  render_account_review
  printf '\n## 3. Accepted SSH grouped by user and method (top 30)\n\n```text\n'
  awk '{print $3,$2}' "$E/ssh_accepted_parsed.txt" | sort | uniq -c | sort -nr | head -30
  printf '```\n\n### Top failed-password source IPs (20)\n\n```text\n'
  awk '/Failed password/ { for (i=1;i<NF;i++) if($i=="from") {print $(i+1); break} }' "$E/ssh_journal.txt" | sort | uniq -c | sort -nr | head -20
  printf '```\n\n### Accepted public-key inventory — all users (top 100 groups)\n\nCount, user, source IP, fingerprint, key type. A dash means not parsed/logged, not an absent key. Full inventory in private evidence.\n\n```text\n'
  head -100 "$E/ssh_key_inventory.txt"
  printf '```\n\n### Fingerprints observed across multiple accounts (top 100)\n\nCount of accounts, fingerprint and account names. Shared keys may be legitimate; verify authorization.\n\n```text\n'
  head -100 "$E/multi_account_keys.txt"
  printf '```\n\n### Cron dispatches by user (selected window, top 30)\n\n```text\n'
  head -30 "$E/cron_users.txt"
  printf '```\n\n## 4. Current controls\n\n```text\n'
  grep -E '^(port|permitrootlogin|pubkeyauthentication|passwordauthentication|challengeresponseauthentication|kbdinteractiveauthentication|authenticationmethods|authorizedkeysfile|authorizedkeyscommand|usepam) ' "$E/ssh_effective.txt" || true
  printf '\nUID 0 local account entries:\n'; cat "$E/uid_zero.txt"
  printf '\nPackage verification (differences require review):\n'; cat "$E/core_package_verify.txt"
  printf '```\n\n## 5. cPanel / rotated logs\n\n'
  printf 'These are matching lines across all retained matching log files; not limited to the selected date range, may contain duplicates, and are not success counts.\n\n| Evidence check | Matching lines | Exit |\n|---|---:|---|\n'
  for x in cpanel_access_log cpanel_session_log cpanel_login_log cpanel_api_log secure_auth_events rotated_cron_matches audit_key_path_mentions; do
    printf '| %s | %s | %s |\n' "$x" "$(wc -l < "$E/$x.txt" | tr -d ' ')" "$(rc_for "$x")"
  done
  printf 'Authorized-key path mentions are from retained audit logs; they do not establish successful changes and can miss encoded paths or unlogged activity. No key files are read.\n'
  printf '\n### Parsed timestamped cPanel indicators (filtered logs)\n\n'
  printf 'Sessions include NEW/PURGE for all observed accounts. Access collection matches management-related terms across all users, not every request. Original log collection status applies; duplicates are possible.\n\n```text\n'
  cat "$E/cpanel_window.txt"
  printf '```\n\n'
  printf '\n## 6. Server-wide persistence review\n\n'
  printf 'Review the private files user_crontabs.txt, system_crontabs.txt, recent_home_indicators.txt, cpanel_account_inventory.txt and enabled_services.txt. The bounded home scan checks metadata for selected script/configuration names under eligible local home paths (depth 5); it does not inspect content or .ssh. Match counts and cron activity do not establish maliciousness.\n'
  printf '\n| Evidence check | Output lines (including headings) | Exit |\n|---|---:|---|\n'
  for x in user_crontabs system_crontabs recent_home_indicators cpanel_account_inventory audit_account_changes; do
    printf '| %s | %s | %s |\n' "$x" "$(wc -l < "$E/$x.txt" | tr -d ' ')" "$(rc_for "$x")"
  done
  printf '\n### Home coverage and hidden script or executable candidates\n\nEach END gives the number of recent candidates. BEGIN without END means incomplete. SKIP and GAP require review.\n\n```text\n'
  awk '$2!="recent"' "$E/recent_home_indicators.txt" 
  printf '```\n'
  printf '\n### Recent system persistence file metadata (latest 50)\n\n```text\n'
  sort -r "$E/recent_system_files.txt" | head -50
  printf '```\n'
  printf '\n## 7. Collection status (0 = command completed, not a clean bill of health)\n\n'
  printf '| Check | Exit code | Interpretation |\n|---|---|---|\n'
  awk -F '\t' 'NR>1 {printf "| %s | %s | %s |\n",$1,$2,$3}' "$STATUS"
  printf '\n## 8. Manual review still required\n\n'
  printf -- '- Verify all observed key fingerprints, IPs and administrator sessions against an approved inventory.\n- Check conditional SSH Match rules and actual running listeners.\n- Review private evidence for user and system cron entries, timers, enabled services, connection and process anomalies, audit changes, cPanel request/session history and recent files across account homes.\n- Evaluate package verification differences and installed versions against trusted vendor advisories.\n- Compare activity with approved access records and investigate unusual scripts offline.\n- Missing or failed log collection is a gap; do not conclude compromise is ruled out.\n'
} > "$S"

# Hash collected outputs so future comparisons can detect accidental changes.
# This is not a trusted acquisition/chain-of-custody attestation.
(
  cd "$OUT" || exit 1
  find evidence -maxdepth 1 -type f -print0 | sort -z | xargs -0 -r sha256sum
  sha256sum summary.md checks.tsv
) > "$OUT/SHA256SUMS"

printf '\nCollection completed. Review the checks status.\nSummary: %s\nPrivate evidence: %s\n' "$S" "$E"
printf 'Share only a reviewed/redacted summary; keep raw evidence under IT control.\n'
