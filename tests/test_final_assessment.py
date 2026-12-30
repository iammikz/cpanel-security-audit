"""Verify risk scoring from synthetic journal records, without running the collector."""

import datetime as dt
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "cpanel-security-audit.sh"
SOURCE = SCRIPT.read_text()
ASSESSMENT = "capture final_assessment " + SOURCE.split("capture final_assessment ", 1)[1].split(
    "\nrender_final_assessment()", 1)[0]
PARSER = re.search(r"^accepted_rows\(\) \{\n.*?^\}", SOURCE, re.M | re.S).group()
RENDER = re.search(r"^render_final_assessment\(\) \{\n.*?^\}", SOURCE, re.M | re.S).group()
RC_HELPER = re.search(r"^rc_for\(\) \{.+\}$", SOURCE, re.M).group()
HEADER = "user | UID | cPanel suspended | SSH OK | failed | SSH IPs | panel NEW | cron runs | processes | review"
START = dt.datetime(2026, 12, 21, 0, tzinfo=dt.timezone.utc)
END = START + dt.timedelta(days=3)
REQUIRED = ("ssh_journal", "account_review", "local_accounts", "uid_zero",
            "process_uids", "cron_journal", "user_crontabs", "system_crontabs",
            "recent_home_indicators", "cpanel_account_inventory", "cpanel_window",
            "cpanel_session_log")


def entry(seconds, ip="192.0.2.1", user="alice", fp="SHA256:fixturekey", method="publickey"):
    t = START + dt.timedelta(seconds=seconds)
    stamp = t.isoformat(timespec="seconds")
    suffix = " ssh2: ED25519 " + fp if fp and method == "publickey" else " ssh2"
    return "{} fixture sshd[123]: Accepted {} for {} from {} port 42000{}".format(
        stamp, method, user, ip, suffix)


def evidence_row(user="alice", uid="1001", flags="-"):
    return "{} | {} | 0 | 0 | 0 | 0 | 0 | 0 | 0 | {}".format(user, uid, flags)


class FinalAssessmentTests(unittest.TestCase):
    def run_assessment(self, events, account_rows=None, status_overrides=None,
                       hourly=10, daily=30, home=None, finish=True, journal_missing=False,
                       stderr_check=None, ascii_locale=False):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            journal = p / "ssh_journal.txt"
            before = "\n".join(events) + "\n" if events else "fixture sshd listening\n"
            if journal_missing:
                before = "-- No entries --\n"
            journal.write_text(before)
            # Execute the real script's accepted-row parser in isolation on fixture data.
            parsed = subprocess.run(
                ["bash", "-c", PARSER + '\naccepted_rows ssh_journal'],
                env={**os.environ, "E": str(p), "LC_ALL": "C"},
                text=True, capture_output=True, check=True,
            )
            (p / "ssh_accepted_parsed.txt").write_text(parsed.stdout)
            rows = [evidence_row()] if account_rows is None else account_rows
            inventory = "\n".join([HEADER, *rows] + (["END INVENTORY"] if finish else [])) + "\n"
            (p / "account_review.txt").write_text(inventory)
            (p / "recent_home_indicators.txt").write_text(home if home is not None else "alice BEGIN\nalice END 0\n")
            for check in REQUIRED:
                file = p / (check + ".txt")
                if not file.exists():
                    file.write_text("")
            if stderr_check:
                (p / (stderr_check + ".err")).write_text("synthetic collection warning")
            statuses = dict.fromkeys(REQUIRED, "0")
            statuses.update(status_overrides or {})
            status = p / "checks.tsv"
            status.write_text("check\texit_code\tnote\n" +
                              "".join("{}\t{}\tfixture\n".format(k, v) for k, v in statuses.items()))
            capture = 'capture() { shift; "$@"; }'
            env = {**os.environ, "PYTHON": sys.executable, "E": str(p), "STATUS": str(status),
                   "START_EPOCH": str(int(START.timestamp())), "END_EPOCH": str(int(END.timestamp())),
                   "SSH_HOURLY_IP_THRESHOLD": str(hourly), "SSH_DAILY_THRESHOLD": str(daily)}
            if ascii_locale:
                # Match Python 3.6 startup under the collector's LC_ALL=C.
                env["LC_ALL"] = "C"
                capture = 'capture() { local python=$2; shift 2; "$python" -X utf8=0 "$@"; }'
            result = subprocess.run(
                ["bash", "-c", capture + "\n" + ASSESSMENT],
                encoding="utf-8", capture_output=True, env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(journal.read_text(), before)
            self.assertEqual((p / "account_review.txt").read_text(), inventory)
            self.assertIn("<!-- ASSESSMENT COMPLETE -->", result.stdout)
            self.assertEqual(result.stderr, "")
            return result.stdout

    def test_ten_distinct_ips_same_account_urgent_even_different_keys(self):
        # Spans midnight, exactly one rolling hour inclusive.
        events = [entry(84600 + 360*i, "192.0.2."+str(i+1), fp="SHA256:k"+str(i))
                  for i in range(10)]
        events[-1] = entry(84600+3600, "192.0.2.10", fp="SHA256:k9")
        output = self.run_assessment(events[::-1])
        self.assertIn("60 / 100", output)
        self.assertIn("**Assessment:** Urgent review", output)
        self.assertIn("10 distinct accepted IPs in 60 min", output)
        self.assertNotIn("| High | Same SSH key across source IPs", output)

    def test_same_key_overlapping_rapid_ip_evidence_not_double_counted(self):
        output = self.run_assessment([entry(i*60, "192.0.2."+str(i+1)) for i in range(10)])
        self.assertIn("60 / 100", output)
        self.assertIn("| High | Same SSH key across source IPs | 0 |", output)

    def test_nine_ips_not_urgent_and_same_key_warning(self):
        output = self.run_assessment([entry(i*60, "192.0.2."+str(i+1)) for i in range(9)])
        self.assertIn("20 / 100", output)
        self.assertIn("**Assessment:** Review required", output)
        self.assertNotIn("| Urgent | Rapid SSH", output)

    def test_outside_hour_not_grouped(self):
        events = [entry(i, "192.0.2."+str(i+1), fp="SHA256:k"+str(i)) for i in range(9)]
        events.append(entry(3610, "192.0.2.10", fp="SHA256:k9"))
        output = self.run_assessment(events)
        self.assertIn("0 / 100", output)
        self.assertNotIn("| Urgent | Rapid SSH", output)

    def test_distinct_ip_count_not_total_logins_or_combined_accounts(self):
        events = [entry(i, "192.0.2.1", fp="SHA256:k"+str(i)) for i in range(20)]
        events += [entry(i+10, "198.51.100."+str(i+1), user="bob", fp="SHA256:b"+str(i)) for i in range(9)]
        output = self.run_assessment(events)
        self.assertIn("0 / 100", output)
        self.assertNotIn("| Urgent | Rapid SSH", output)

    def test_rolling_24h_volume_exceeds_threshold_not_equals(self):
        events = [entry(82800 + i*1200) for i in range(31)]
        self.assertIn("0 / 100", self.run_assessment(events[:30]))
        output = self.run_assessment(events)
        self.assertIn("15 / 100", output)
        self.assertIn("31 accepted records in 24 h", output)
        self.assertIn("0 / 100", self.run_assessment(events, daily=60))

    def test_inclusive_24h_boundary_and_outside(self):
        events = [entry(i) for i in range(30)]
        self.assertIn("15 / 100", self.run_assessment(events+[entry(86400)]))
        self.assertIn("0 / 100", self.run_assessment(events+[entry(86430)]))

    def test_missing_key_fingerprint_is_coverage_gap_not_reuse(self):
        output = self.run_assessment([entry(1, fp=None), entry(30, "192.0.2.2", fp=None)])
        self.assertIn("0 / 100", output)
        self.assertIn("**Evidence coverage:** Partial", output)
        self.assertIn("2 accepted public-key rows lack a usable key fingerprint", output)
        self.assertIn("**Assessment:** Inconclusive", output)
        self.assertNotIn("| High | Same SSH key", output)

    def test_shared_fingerprint_across_accounts_not_same_account_rule(self):
        output = self.run_assessment([entry(1), entry(10, "192.0.2.2", user="bob")])
        self.assertIn("10 / 100", output)
        self.assertIn("Fingerprint shared across accounts", output)
        self.assertNotIn("| High | Same SSH key", output)

    def test_partial_evidence_does_not_suppress_urgent_observation(self):
        output = self.run_assessment([entry(i, "192.0.2."+str(i+1)) for i in range(10)],
                                     status_overrides={"ssh_journal": "124"}, finish=False)
        self.assertIn("60 / 100", output)
        self.assertIn("Urgent review", output)
        self.assertIn("**Evidence coverage:** Partial", output)

    def test_ascii_locale_renders_incident_and_quiet_window_assessments(self):
        events = [entry(i, "192.0.2." + str(i + 1)) for i in range(10)]
        incident = self.run_assessment(events, ascii_locale=True)
        self.assertIn("**Review-priority risk score:** 60 / 100", incident)
        self.assertIn("**Assessment:** Urgent review", incident)

        quiet = self.run_assessment([], ascii_locale=True, journal_missing=True)
        self.assertIn("**Review-priority risk score:** 0 / 100", quiet)
        self.assertIn("**Assessment:** Inconclusive", quiet)
        self.assertIn("**Evidence coverage:** Partial", quiet)
        self.assertIn("No usable selected SSH journal records", quiet)

    def test_insufficient_data_not_given_false_zero_score(self):
        output = self.run_assessment([], account_rows=[], finish=False, journal_missing=True,
                                     status_overrides={"ssh_journal": "124", "account_review": "124"})
        self.assertIn("**Evidence coverage:** Insufficient", output)
        self.assertIn("Unavailable (insufficient evidence", output)
        self.assertIn("**Assessment:** Inconclusive", output)

    def test_score_is_capped_and_repeated_indicators_do_not_multiply(self):
        events = [entry(i, "192.0.2."+str(i+1)) for i in range(10)]
        rows = [evidence_row("alice", flags="review cron, failures and success, 10+ failures"),
                evidence_row("bob", flags="review cron"), evidence_row("otherroot", "0", "extra UID 0")]
        output = self.run_assessment(events, account_rows=rows, home="alice BEGIN\nalice REVIEW 0 0 1001 0o755 fictional\nalice END 1\n")
        self.assertIn("100 / 100", output)
        self.assertIn("| High | Cron persistence candidates | 15 |", output)
        self.assertIn("| Review | Repeated SSH failures | 0 |", output)
        self.assertIn("| Urgent | Additional UID 0 identities | 25 |", output)

    def test_ipv4_mapped_ipv6_alias_not_double_counted(self):
        output = self.run_assessment([entry(0), entry(30, "::ffff:192.0.2.1")])
        self.assertIn("0 / 100", output)
        self.assertNotIn("| High | Same SSH key across source IPs", output)

    def test_timestamp_offsets_and_unsorted_rows(self):
        first = entry(0)
        original = entry(60, "192.0.2.2")
        shifted = original.replace("2026-12-21T00:01:00+00:00", "2026-12-21T08:01:00+08:00")
        self.assertNotEqual(shifted, original)
        output = self.run_assessment([shifted, first])
        self.assertIn("20 / 100", output)
        self.assertIn("2026-12-21 00:01:00 UTC", output)

    def test_stderr_and_empty_home_lower_coverage(self):
        output = self.run_assessment([], stderr_check="account_review", home="")
        self.assertIn("**Evidence coverage:** Partial", output)
        self.assertIn("account_review reported stderr", output)
        self.assertIn("No home coverage records", output)
        self.assertIn("**Assessment:** Inconclusive", output)

    def test_invalid_cli_thresholds_rejected_before_collection(self):
        for args in (["--ssh-hourly-ip-threshold", "1"], ["--ssh-daily-threshold", "0"]):
            result = subprocess.run(["bash", str(SCRIPT), *args],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Invalid SSH", result.stderr)

    @unittest.skipUnless(shutil.which("pandoc"), "optional Pandoc GFM preview check")
    def test_final_assessment_markdown_table_renders(self):
        output = self.run_assessment([entry(i*60, "192.0.2."+str(i+1)) for i in range(10)])
        html = subprocess.run(["pandoc", "--from=gfm", "--to=html"], input=output,
                              text=True, capture_output=True, check=True).stdout
        self.assertIn("<table>", html)
        self.assertRegex(html, r"<th(?:\s[^>]*)?>Score points</th>")
        self.assertIn("60 / 100", html)
        self.assertIn("Urgent review", html)
        self.assertNotIn("<pre>", html)

    def test_assessment_render_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            (p / "final_assessment.txt").write_text("**Review-priority risk score:** 0")
            (p / "checks.tsv").write_text("check\texit_code\tnote\nfinal_assessment\t124\ttimed out\n")
            output = subprocess.run(
                ["bash", "-c", RC_HELPER+"\n"+RENDER+"\nrender_final_assessment"],
                env={**os.environ, "E": str(p), "STATUS": str(p / "checks.tsv")},
                text=True, capture_output=True, check=True,
            ).stdout
            self.assertIn("**Review-priority risk score:** Unavailable", output)
            self.assertIn("Inconclusive", output)
            self.assertNotIn("risk score:** 0", output)
        self.assertIn("\n  render_final_assessment\n} > \"$S\"", SOURCE)

    def test_configurable_hourly_threshold(self):
        events = [entry(i, "192.0.2."+str(i+1), fp="SHA256:k"+str(i)) for i in range(5)]
        self.assertIn("0 / 100", self.run_assessment(events))
        self.assertIn("60 / 100", self.run_assessment(events, hourly=5))


if __name__ == "__main__":
    unittest.main()
