"""Exercise the actual CLI range setup without privileged collection."""
import datetime as dt
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "cpanel-security-audit.sh"
SOURCE = SCRIPT.read_text()
# Stop before the root gate, never running production collection commands.
SETUP = SOURCE.split("[[ $EUID -eq 0 ]]", 1)[0]
JOURNALS = "\n".join(line for line in SOURCE.splitlines()
                     if line.startswith("capture ") and " journalctl " in line
                     and "--since" in line)
AUDITD = "\n".join(line for line in SOURCE.splitlines()
                   if line.startswith("capture ") and " ausearch " in line)
CPANEL = SOURCE.split('capture cpanel_window ', 1)[1].split("\n# Build a minimized summary.", 1)[0]
HOME = SOURCE.split('capture recent_home_indicators ', 1)[1].split("\n# Package/configuration checks", 1)[0]
SYSTEM_FILES = next(line for line in SOURCE.splitlines()
                    if line.startswith("capture recent_system_files "))


class DateRangeTests(unittest.TestCase):
    def run_setup(self, *args, tz="UTC", extra=""):
        return subprocess.run(
            ["bash", "-c", SETUP + '\nprintf "%s\\n" "$START" "$END" "$START_EPOCH" "$END_EPOCH"\n' + extra,
             "range-test", *args],
            env={**os.environ, "TZ": tz}, text=True, capture_output=True,
        )

    def test_date_only_includes_entire_end_day(self):
        result = self.run_setup("--since", "2026-12-15", "--until", "2026-12-22",
                                tz="Asia/Manila")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[:2],
                         ["2026-12-15 00:00:00 +0800", "2026-12-22 23:59:59 +0800"])
        start, end = map(int, result.stdout.splitlines()[2:4])
        self.assertEqual(end - start, 8 * 86400 - 1)

    def test_explicit_times_and_offset(self):
        result = self.run_setup("--since", "2026-12-21 11:30:00 +0800",
                                "--until", "2026-12-23 12:05:00 +0800")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[:2],
                         ["2026-12-21 03:30:00 +0000", "2026-12-23 04:05:00 +0000"])

    def test_spring_forward_calendar_day(self):
        result = self.run_setup("--since", "2026-03-08", "--until", "2026-03-08",
                                tz="America/New_York")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[:2],
                         ["2026-03-08 00:00:00 -0500", "2026-03-08 23:59:59 -0400"])
        start, end = map(int, result.stdout.splitlines()[2:4])
        self.assertEqual(end - start, 23 * 3600 - 1)

    def test_default_and_existing_relative_start(self):
        for args, days in [((), 7), (("--since", "14 days ago"), 14)]:
            before = int(dt.datetime.now(dt.timezone.utc).timestamp())
            result = self.run_setup(*args)
            after = int(dt.datetime.now(dt.timezone.utc).timestamp())
            self.assertEqual(result.returncode, 0, result.stderr)
            start, end = map(int, result.stdout.splitlines()[2:4])
            self.assertLessEqual(before, end)
            self.assertLessEqual(end, after)
            self.assertGreaterEqual(end-start, days*86400)
            self.assertLessEqual(end-start, days*86400 + after-before)

    def test_today_is_capped_at_now(self):
        today = dt.datetime.now(dt.timezone.utc).date().isoformat()
        result = self.run_setup("--since", today, "--until", today)
        self.assertEqual(result.returncode, 0, result.stderr)
        end = int(result.stdout.splitlines()[3])
        self.assertLessEqual(end, int(dt.datetime.now(dt.timezone.utc).timestamp()))

    def test_invalid_reversed_future_rejected_before_root_gate(self):
        cases = [
            (["--until"], "Usage:"),
            (["--until", "not-a-date"], "Invalid end date"),
            (["--until", ""], "Invalid end date"),
            (["--since", "  "], "Invalid start date"),
            (["--until", "2026-02-30"], "Invalid end date"),
            (["--since", "2026-02-30"], "Invalid start date"),
            (["--since", "2026-12-23", "--until", "2026-12-22"], "Start time must not be after end time"),
            (["--until", "2100-01-01"], "End date is in the future"),
            (["--until", "2100-01-01 12:00:00"], "End time is in the future"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                # Test the pre-collection prefix only, even if a regression makes the invalid input valid.
                result = self.run_setup(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(expected, result.stderr)

    def test_every_journal_and_auditd_check_uses_resolved_bounds(self):
        result = self.run_setup("--since", "2026-12-15", "--until", "2026-12-22",
                                extra='capture() { printf "%s " "$@"; printf "\\n"; }\n'
                                + JOURNALS + "\n" + AUDITD)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = result.stdout.splitlines()
        start, end = map(int, rows[2:4])
        self.assertEqual(len(rows[4:]), 8)
        for row in rows[4:9]:
            self.assertIn("--since @{}".format(start), row)
            self.assertIn("--until @{}.999999".format(end), row)
        for row in rows[9:]:
            self.assertIn("-ts 12/15/26 00:00:00 -te 12/22/26 23:59:59", row)

    def test_file_metadata_window_includes_boundaries_and_excludes_outside(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            start = int(dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc).timestamp())
            end = int(dt.datetime(2026, 12, 22, 23, 59, 59, tzinfo=dt.timezone.utc).timestamp())
            for name, nanos in [("before", start*10**9-1), ("start", start*10**9),
                                ("end", end*10**9+999999999), ("after", (end+1)*10**9)]:
                p = root / name
                p.touch()
                os.utime(p, ns=(nanos, nanos))
            # Keep the exact production filter, replacing only its roots with fixtures.
            command = SYSTEM_FILES.replace("/etc/systemd/system /etc/cron.d /var/spool/cron", '"$1"')
            result = subprocess.run(
                ["bash", "-c", 'START_EPOCH=$2; END_EPOCH=$3; capture() { shift; "$@"; }\n' + command,
                 "fixture", tmp, str(start), str(end)], text=True, capture_output=True,
                env={**os.environ, "TZ": "UTC"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual({Path(line.split()[-1]).name for line in result.stdout.splitlines()},
                             {"start", "end"})

    def test_cpanel_parser_respects_historical_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cpanel_session_log.txt").write_text(
                "[2026-12-14 23:59:59 +0000] 192.0.2.1 NEW before:x\n"
                "[2026-12-15 00:00:00 +0000] 192.0.2.2 NEW first:x\n"
                "[2026-12-22 23:59:59 +0000] 192.0.2.3 NEW last:x\n"
                "[2026-12-23 00:00:00 +0000] 192.0.2.4 NEW after:x\n")
            (root / "cpanel_access_log.txt").write_text("")
            result = subprocess.run(
                ["bash", "-c", SETUP + '\nPYTHON=$FIXTURE_PYTHON; E=$FIXTURE_E\n' + CPANEL,
                 "fixture", "--since", "2026-12-15", "--until", "2026-12-22"],
                text=True, capture_output=True, env={**os.environ, "TZ": "UTC", "FIXTURE_PYTHON": sys.executable, "FIXTURE_E": tmp},
            )
            # Positional arguments for SETUP must be only the flags.
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("selected | first NEW : 1", result.stdout)
            self.assertIn("selected | last NEW : 1", result.stdout)
            self.assertNotIn("before NEW", result.stdout)
            self.assertNotIn("after NEW", result.stdout)

    def test_home_metadata_excludes_files_changed_after_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"; home.mkdir()
            path = home / ".fixture.sh"; path.touch()
            stamp = int(max(path.stat().st_mtime, path.stat().st_ctime))
            passwd = root / "passwd"; passwd.write_text("fixture:x:1001:1001::{}:/bin/bash\n".format(home))
            command = HOME.replace("/etc/passwd", str(passwd))
            for start, end, expected in [(stamp, stamp, True), (stamp-10, stamp-1, False),
                                         (stamp+1, stamp+10, False)]:
                result = subprocess.run(
                    ["bash", "-c", "PYTHON=$1; START_EPOCH=$2; END_EPOCH=$3; OUT=$4; OUTPUT_DIR=$5\n" + command,
                     "fixture", sys.executable, str(start), str(end), str(root / "unused-report"), str(root)],
                    text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("fixture REVIEW" in result.stdout, expected)
                self.assertIn("fixture END {}".format(int(expected)), result.stdout)

    def test_help_documents_option(self):
        result = self.run_setup("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn('--until', result.stdout)


if __name__ == "__main__":
    unittest.main()
