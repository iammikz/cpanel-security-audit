"""Test report setup with private temporary fixtures, never the root collector."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "cpanel-security-audit.sh"
SOURCE = SCRIPT.read_text()
SETUP = SOURCE.split("[[ $EUID -eq 0 ]]", 1)[0]
CREATE = "resolve_output_parent() {" + SOURCE.split("resolve_output_parent() {", 1)[1].split("\ncapture() {", 1)[0]
VALIDATOR = CREATE.split("<<'PYTHON_OUTPUT_PARENT'\n", 1)[1].split("\nPYTHON_OUTPUT_PARENT", 1)[0]
HOME = SOURCE.split("capture recent_home_indicators ", 1)[1].split("\n# Package/configuration checks", 1)[0]


class OutputDirectoryTests(unittest.TestCase):
    def setup(self, *args, create=False):
        # Use the real argument parsing and destination initialization, but
        # omit both the root gate and all collection commands.
        command = SETUP + '\nPYTHON=$FIXTURE_PYTHON\n'
        if create:
            command += CREATE + '\nprintf "%s\\n" "$OUT"\n'
        else:
            command += 'printf "%s\\n" "$OUTPUT_DIR"\n'
        return subprocess.run(["bash", "-c", command, "fixture", *args],
                              env={**os.environ, "FIXTURE_PYTHON": sys.executable},
                              text=True, capture_output=True)

    def test_default_and_help(self):
        result = self.setup()
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "/root"))
        help_result = self.setup("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("--output-dir", help_result.stdout)
        self.assertIn("default /root", help_result.stdout)
        self.assertEqual(self.setup("--output-dir").returncode, 2)

    def test_custom_parent_unique_private_reports_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp) / "audit reports"
            parent.mkdir(mode=0o755)
            marker = parent / "existing.txt"
            marker.write_text("preserve")
            original_mode = stat.S_IMODE(parent.stat().st_mode)
            paths = []
            for _ in range(2):
                result = self.setup("--output-dir", str(parent) + "/", "--since", "14 days ago", create=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = Path(result.stdout.strip())
                paths.append(report)
                self.assertEqual(report.parent, parent)
                self.assertRegex(report.name, r"^cpanel-security-audit-\d{8}T\d{6}Z\.[A-Za-z0-9]{6}$")
                self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((report / "evidence").stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((report / "checks.tsv").stat().st_mode), 0o600)
                self.assertEqual((report / "checks.tsv").read_text(), "check\texit_code\tnote\n")
            self.assertNotEqual(*paths)
            self.assertEqual(marker.read_text(), "preserve")
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), original_mode)

    def test_reject_missing_relative_control_and_ssh_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            for path in ("", "relative", str(parent / "missing"), str(parent / "unused" / ".."),
                         str(parent / ".ssh" / "never-read"), str(parent) + "\n"):
                with self.subTest(path=path):
                    result = self.setup("--output-dir", path, create=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(list(parent.iterdir()), [])

    def test_reject_symlink_and_regular_file(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            real = parent / "real"
            real.mkdir()
            alias = parent / "alias"
            alias.symlink_to(real, target_is_directory=True)
            file = parent / "file"
            file.touch()
            for path in (alias, alias / "nested", file):
                with self.subTest(path=path):
                    result = self.setup("--output-dir", str(path), create=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("no symlinks", result.stderr)
            self.assertEqual(list(real.iterdir()), [])

    def test_reject_writable_nonsticky_ancestor(self):
        with tempfile.TemporaryDirectory() as temp:
            unsafe = Path(temp) / "unsafe"
            unsafe.mkdir()
            safe_child = unsafe / "child"
            safe_child.mkdir(mode=0o700)
            unsafe.chmod(0o777)
            result = self.setup("--output-dir", str(safe_child), create=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("writable by other users", result.stderr)
            self.assertEqual(list(safe_child.iterdir()), [])

    def test_nonroot_owned_path_rejected_when_collecting_as_root(self):
        # Model the metadata of a non-root-owned parent even when tests run
        # unprivileged. Do not chown or access any real production directory.
        # Use a purely synthetic metadata chain; test the real validator.
        code = ("import sys,os,stat,types\nfrom unittest.mock import patch\nvalidator=" + repr(VALIDATOR)
                + "\nwith patch('os.geteuid',return_value=0), patch('os.lstat',side_effect=lambda p: types.SimpleNamespace(st_uid=12345 if str(p)=='/fixture' else 0,st_mode=stat.S_IFDIR|0o700)):\n"
                + "    exec(compile(validator,'<validator>','exec'))\n")
        result = subprocess.run([sys.executable, "-I", "-c", code, "/fixture"],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("root-controlled", result.stderr)

    def test_report_directories_not_counted_as_home_candidates(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "home"
            home.mkdir()
            parent = home / "reports"
            parent.mkdir()
            report = Path(self.setup("--output-dir", str(parent), create=True).stdout.strip())
            self.assertEqual(report.parent, parent)
            previous = parent / "cpanel-security-audit-20261230T000000Z.AbCdEf"
            previous.mkdir()
            nonreport = parent / "cpanel-security-audit-not-a-report"
            nonreport.mkdir()
            for p in (report, previous, nonreport):
                (p / ".hidden.sh").touch()
            passwd = root / "passwd"
            passwd.write_text("fixture:x:1001:1001::{}:/bin/bash\n".format(home))
            command = HOME.replace("/etc/passwd", str(passwd))
            now = int(time.time())
            result = subprocess.run(
                ["bash", "-c", "PYTHON=$1; START_EPOCH=$2; END_EPOCH=$3; OUT=$4; OUTPUT_DIR=$5\n" + command,
                 "fixture", sys.executable, str(now-60), str(now+60), str(report), str(parent)],
                text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(str(nonreport / ".hidden.sh"), result.stdout)
            self.assertNotIn(str(report / ".hidden.sh"), result.stdout)
            self.assertNotIn(str(previous / ".hidden.sh"), result.stdout)
            self.assertIn("fixture END 1", result.stdout)


if __name__ == "__main__":
    unittest.main()
