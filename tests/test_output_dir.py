"""Exercise real output setup and publication with synthetic, private files."""
import hashlib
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
CREATE = "report_destination() {" + SOURCE.split("report_destination() {", 1)[1].split("\ncapture() {", 1)[0]
CREATE = CREATE.replace('report_destination stage "/root"', 'report_destination stage "$FIXTURE_STAGE"')
HELPER = CREATE.split("OUTPUT_DIR=$(report_destination", 1)[0]
FINALIZE = "# Hash collected outputs" + SOURCE.split("# Hash collected outputs", 1)[1]
HOME = SOURCE.split("capture recent_home_indicators ", 1)[1].split("\n# Package/configuration checks", 1)[0]


class OutputDirectoryTests(unittest.TestCase):
    def setup(self, *args, stage=None, finish=False):
        command = SETUP + '\nPYTHON=$FIXTURE_PYTHON\n'
        if stage is None:
            command += 'printf "%s\\n" "$OUTPUT_DIR"\n'
        else:
            command += CREATE
            if finish:
                command += ('\nS="$OUT/summary.md"; printf "fixture summary\\n" > "$S"; '
                            'printf "fixture evidence\\n" > "$E/fixture.txt"\n' + FINALIZE)
            else:
                command += '\nprintf "%s\\n" "$OUT"\n'
        return subprocess.run(["bash", "-c", command, "fixture", *args],
                              env={**os.environ, "FIXTURE_PYTHON": sys.executable,
                                   "FIXTURE_STAGE": str(stage or "")},
                              text=True, capture_output=True)

    def publish(self, report, parent):
        return subprocess.run(
            ["bash", "-c", 'PYTHON=$1\n' + HELPER + '\nreport_destination publish "$2" "$3"',
             "fixture", sys.executable, str(report), str(parent)], text=True, capture_output=True)

    def complete_fixture(self, report):
        files = {"summary.md": b"summary\n", "evidence/fixture.txt": b"evidence\n"}
        for rel, data in files.items():
            p = report / rel
            p.write_bytes(data)
            p.chmod(0o600)
        manifest = report / "SHA256SUMS"
        manifest.write_text("".join(hashlib.sha256(data).hexdigest() + "  " + rel + "\n"
                                   for rel, data in files.items()))
        manifest.chmod(0o600)

    def assert_private(self, report):
        self.assertRegex(report.name, r"^cpanel-security-audit-\d{8}T\d{6}Z\.[A-Za-z0-9]{6}$")
        self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((report / "evidence").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((report / "checks.tsv").stat().st_mode), 0o600)
        self.assertEqual((report / "checks.tsv").read_text(), "check\texit_code\tnote\n")
        verified = subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=str(report),
                                  text=True, capture_output=True)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_default_and_help(self):
        result = self.setup()
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "/root"))
        self.assertIn("--output-dir", self.setup("--help").stdout)
        self.assertEqual(self.setup("--output-dir").returncode, 2)

    def test_stage_then_move_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, dest = root / "stage", root / "audit reports"
            stage.mkdir(mode=0o700); dest.mkdir(mode=0o755)
            marker = dest / "existing.txt"
            marker.write_text("preserve")
            # Deliberately allow non-sticky writes at the destination so it
            # would be rejected as a staging directory. Collection must
            # still remain inside stage, then publish a completed directory.
            dest.chmod(0o777)
            for _ in range(2):
                result = self.setup("--output-dir", str(dest), "--since", "14 days ago", stage=stage, finish=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Summary: " + str(dest), result.stdout)
                self.assertEqual(list(stage.iterdir()), [])
            reports = sorted(p for p in dest.iterdir() if p.is_dir())
            self.assertEqual(len(reports), 2)
            for report in reports:
                self.assert_private(report)
            self.assertEqual(marker.read_text(), "preserve")
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o777)

    def test_initial_setup_leaves_destination_untouched(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, dest = root / "stage", root / "user1"
            stage.mkdir(); dest.mkdir()
            result = self.setup("--output-dir", str(dest), stage=stage)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = Path(result.stdout.strip())
            self.assertEqual(report.parent, stage)
            self.assertEqual(list(dest.iterdir()), [])

    def test_default_no_relocation(self):
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp)
            result = self.setup("--output-dir", str(stage), stage=stage, finish=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_private(next(stage.iterdir()))

    def test_invalid_missing_symlink_regular_file_and_ssh_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, dest = root / "stage", root / "real"
            stage.mkdir(); dest.mkdir()
            alias = root / "alias"; alias.symlink_to(dest, target_is_directory=True)
            file = root / "file"; file.touch()
            for path in ("", "relative", str(root / "missing"), str(root / "unused" / ".."),
                         str(root / ".ssh" / "never-read"), str(root) + "\n",
                         str(alias), str(alias / "nested"), str(file)):
                with self.subTest(path=path):
                    result = self.setup("--output-dir", path, stage=stage)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(list(stage.iterdir()), [])
                    self.assertEqual(list(dest.iterdir()), [])

    def test_untrusted_staging_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, dest = root / "stage", root / "dest"
            stage.mkdir(); dest.mkdir()
            stage.chmod(0o777)
            result = self.setup("--output-dir", str(dest), stage=stage)
            self.assertEqual(result.returncode, 1)
            self.assertIn("staging path must be root-controlled", result.stderr)
            self.assertEqual(list(stage.iterdir()), [])

    def test_collision_bad_checksum_and_changed_destination_keep_original(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage, dest = root / "stage", root / "dest"
            stage.mkdir(); dest.mkdir()
            setup = self.setup("--output-dir", str(dest), stage=stage)
            report = Path(setup.stdout.strip())
            self.complete_fixture(report)
            collision = dest / report.name
            collision.mkdir()
            result = self.publish(report, dest)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(report.exists())
            self.assertEqual(list(collision.iterdir()), [])
            collision.rmdir()
            (report / "summary.md").write_text("corrupted")
            result = self.publish(report, dest)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(report.exists())
            self.assertEqual(list(dest.iterdir()), [])
            self.complete_fixture(report)
            dest.rmdir()
            dest.symlink_to(stage, target_is_directory=True)
            result = self.publish(report, dest)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(report.exists())

    def test_actual_cross_filesystem_move_when_available(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory(dir=str(SCRIPT.parent)) as other:
            stage = Path(temp)
            dest = Path(other)
            if stage.stat().st_dev == dest.stat().st_dev:
                self.skipTest("No second writable filesystem for integration test")
            result = self.setup("--output-dir", str(dest), stage=stage, finish=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(stage.iterdir()), [])
            self.assert_private(next(dest.iterdir()))
            self.assertEqual(len(list(dest.iterdir())), 1)

    def test_report_directories_not_counted_as_home_candidates(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "home"; home.mkdir()
            parent = home / "reports"; parent.mkdir()
            report = parent / "cpanel-security-audit-20261230T000000Z.AbCdEf"; report.mkdir()
            previous = parent / "cpanel-security-audit-20261229T000000Z.AbCdEf"; previous.mkdir()
            nonreport = parent / "cpanel-security-audit-not-a-report"; nonreport.mkdir()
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
