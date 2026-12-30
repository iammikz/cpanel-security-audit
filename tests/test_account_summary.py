"""Render Section 2 using synthetic evidence, without running the privileged collector."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "cpanel-security-audit.sh"
RAW_HEADER = (
    "user | UID | cPanel suspended | SSH OK | failed | SSH IPs | "
    "panel NEW | cron runs | processes | review"
)
PREAMBLE = "Account inventory and review signals. Counts reflect available evidence only. Check source errors below."
ROWS = [
    "admin_user | 1001 | 0 | 2 | 4 | 1 | 3 | 5 | 6 | failures and success",
    "inactive | 1002 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | -",
]
HEADER = (
    "| Account | UID | cPanel suspended | SSH successes | SSH failures | "
    "SSH source IPs | New cPanel sessions | Cron dispatches | Running processes | Review flags |"
)
SEPARATOR = "|------|-----|------------------|--------|--------|---------|-----------|-----------|-----------|--------|"


class AccountSummaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SCRIPT.read_text()
        # Extract only the pure rendering function and its evidence status helper.
        # Never source the full collector, which requires root and inspects the host.
        section_start = source.index("render_account_review() {")
        section_end = source.index('\nS="$OUT/summary.md"', section_start)
        helper = re.search(r"^rc_for\(\) \{.+\}$", source, re.M).group(0)
        cls.render = helper + "\n" + source[section_start:section_end] + "\nrender_account_review\n"
        summary = source[section_end : source.index("# Hash collected outputs", section_end)]
        assert "\n  render_account_review\n" in summary

    def render_section(self, lines, exit_code=0):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            raw = p / "account_review.txt"
            content = "\n".join(lines) + "\n"
            raw.write_text(content)
            status = p / "checks.tsv"
            status.write_text(f"check\texit_code\tnote\naccount_review\t{exit_code}\tfixture\n")
            result = subprocess.run(
                ["bash", "-c", self.render],
                env={**os.environ, "E": str(p), "STATUS": str(status), "LC_ALL": "C"},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(raw.read_text(), content, "raw evidence must not change")
            self.assertEqual(result.stderr, "")
            return result.stdout

    def test_complete_markdown_table_and_legend(self):
        output = self.render_section([PREAMBLE, RAW_HEADER, *ROWS, "END INVENTORY"])
        self.assertIn(HEADER + "\n" + SEPARATOR, output)
        self.assertIn("| `admin_user` | 1001 | `0` | 2 | 4 | 1 | 3 | 5 | 6 | failures and success |", output)
        self.assertIn("| `inactive` | 1002 | `1` | 0 | 0 | 0 | 0 | 0 | 0 | - |", output)
        self.assertIn("\n\nInventory marker: `END INVENTORY`\n", output)
        self.assertNotIn("```text", output)
        self.assertNotIn("INCOMPLETE", output)
        self.assertIn("### Account column guide", output)
        self.assertIn("Session creation is not proof", output)
        self.assertIn("not failed attempts", output)
        self.assertIn("Do not add those counts together", output)
        self.assertIn("Hidden home-file candidates are reported separately", output)

    def test_unfinished_inventory_stays_incomplete(self):
        output = self.render_section([PREAMBLE, RAW_HEADER, ROWS[0]])
        self.assertIn("INCOMPLETE account review", output)
        self.assertNotIn("Inventory marker: `END INVENTORY`", output)

    def test_failed_collection_even_with_end_marker(self):
        output = self.render_section([PREAMBLE, RAW_HEADER, *ROWS, "END INVENTORY"], exit_code=124)
        self.assertIn("INCOMPLETE account review", output)

    def test_malformed_row_does_not_break_table(self):
        output = self.render_section([PREAMBLE, RAW_HEADER, ROWS[0], "broken | row", "END INVENTORY"])
        self.assertNotIn("broken | row", output)
        self.assertIn("unexpected account inventory lines were omitted", output)
        self.assertIn("INCOMPLETE account review", output)

    def test_missing_header_and_empty_inventory_are_incomplete(self):
        missing = self.render_section([PREAMBLE, "END INVENTORY"])
        self.assertIn("header unavailable", missing)
        self.assertIn("INCOMPLETE account review", missing)
        empty = self.render_section([PREAMBLE, RAW_HEADER, "END INVENTORY"])
        self.assertIn("No account rows were observed", empty)
        self.assertIn("INCOMPLETE account review", empty)

    @unittest.skipUnless(shutil.which("pandoc"), "optional Pandoc GFM preview check")
    def test_gfm_preview_renders_account_table_and_legend(self):
        output = self.render_section([PREAMBLE, RAW_HEADER, *ROWS, "END INVENTORY"])
        html = subprocess.run(
            ["pandoc", "--from=gfm", "--to=html"], input=output,
            text=True, capture_output=True, check=True
        ).stdout
        tables = re.findall(r"<table>.*?</table>", html, re.S)
        self.assertEqual(len(tables), 2, "inventory and column guide must both render as tables")
        self.assertEqual(len(re.findall(r"<th(?:\s[^>]*)?>", tables[0])), 10)
        self.assertEqual(len(re.findall(r"<td(?:\s[^>]*)?>", tables[0])), 20)
        self.assertNotIn("END INVENTORY", tables[0])
        self.assertIn("<code>admin_user</code>", tables[0])
        self.assertIn("<code>END INVENTORY</code>", html)


if __name__ == "__main__":
    unittest.main()
