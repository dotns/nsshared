"""Release policy regression tests, including real Git tag selection."""

import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import api_surface
import semver


def version(text):
    return semver.Version.parse(text, "test Cargo.toml")


class Compatibility(unittest.TestCase):
    def check(self, old, new, before, after):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = api_surface.check_surface("facade", "v" + old, before, after,
                                               version(old), version(new))
        return status, out.getvalue(), err.getvalue()

    def test_removed_api_requires_incompatible_release(self):
        before = {"field facade::Resource.vip: Option<Vec<u8>>"}
        for old, new, status, suggestion in [
            ("0.14.0", "0.14.0", 1, "0.15.0"),
            ("0.14.0", "0.14.1", 1, "0.15.0"),
            ("0.14.0", "0.14.1-rc.0", 1, "0.15.0"),
            ("0.14.0", "0.15.0-rc.0", 0, None),
            ("0.14.0", "0.15.0", 0, None),
            ("0.14.0", "1.0.0-rc.0", 0, None),
            ("1.2.0", "1.3.0", 1, "2.0.0"),
            ("1.2.0", "2.0.0-rc.0", 0, None),
            ("0.0.1", "0.0.2", 1, "0.1.0"),
        ]:
            with self.subTest(old=old, new=new):
                result, out, err = self.check(old, new, before, set())
                self.assertEqual(result, status)
                self.assertIn("missing: field facade::Resource.vip", out)
                self.assertIn(f"{old} -> {new}", out)
                if suggestion:
                    self.assertIn(suggestion, err)
                    self.assertIn(suggestion + "-rc.0", err)
                else:
                    self.assertIn("permitted by the version bump", out)
                    self.assertEqual(err, "")

    def test_compatible_additions_and_unchanged_api_pass(self):
        for after in ({"struct facade::Resource"}, {"struct facade::Resource", "fn facade::new()"}):
            self.assertEqual(self.check("0.14.0", "0.14.1", {"struct facade::Resource"}, after)[0], 0)

    def test_downgrade_is_not_a_breaking_bump(self):
        with self.assertRaisesRegex(ValueError, "older than baseline"):
            self.check("1.0.0", "0.15.0", {"struct facade::Old"}, set())

    def test_invalid_or_missing_version_is_an_error(self):
        for value in (None, "", "v0.15.0", "0.15", "00.15.0", "0.15.0-rc.00", "0.15.0-", 15):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "test Cargo.toml"):
                version(value)
        self.assertEqual(version("0.15.0-rc.0+build.01").core, (0, 15, 0))

    def test_workspace_version_errors_identify_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = pathlib.Path(directory) / "Cargo.toml"
            for content in ('[workspace]\n', '[workspace.package]\nversion = "bad"\n'):
                manifest.write_text(content)
                with self.assertRaisesRegex(ValueError, "Cargo.toml"):
                    semver.workspace_version(directory)

    def test_facade_command_uses_package_versions(self):
        argv = ["api_surface.py", "check", "facade", "--baseline", "v0.14.0"]
        for candidate, expected in [("0.14.1", 1), ("0.15.0-rc.0", 0)]:
            with self.subTest(candidate=candidate), mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(api_surface.subprocess, "check_output", return_value="abc\n"), \
                    mock.patch.object(api_surface, "export"), \
                    mock.patch.object(api_surface, "workspace_packages", side_effect=[
                        {"facade": version("0.14.0")}, {"facade": version(candidate)}]), \
                    mock.patch.object(api_surface, "listing", side_effect=[{"field facade::R.vip: u8"}, set()]), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(api_surface.main(), expected)


class BaselineSelection(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("commit", "--allow-empty", "-qm", "initial")
        self.git("tag", "v0.13.0")
        self.git("commit", "--allow-empty", "-qm", "stable")
        self.git("tag", "-a", "v0.14.0", "-m", "stable")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def select(self, candidate):
        return semver.select_baseline(self.root, version(candidate))

    def test_rcs_and_final_compare_with_previous_stable(self):
        self.git("commit", "--allow-empty", "-qm", "rc")
        self.git("tag", "v0.15.0-rc.0")
        for candidate in ("0.15.0-rc.0", "0.15.0-rc.1", "0.15.0"):
            self.assertEqual(self.select(candidate), "v0.14.0")
        self.git("tag", "v0.15.0")
        self.assertEqual(self.select("0.15.0"), "v0.14.0")
        self.assertEqual(self.select("0.15.1"), "v0.15.0")

    def test_forgotten_bump_still_compares_with_same_version_ancestor(self):
        self.git("commit", "--allow-empty", "-qm", "unversioned change")
        self.assertEqual(self.select("0.14.0"), "v0.14.0")

    def test_unreachable_tags_are_ignored_and_order_is_numeric(self):
        self.git("tag", "v0.9.0")
        self.git("checkout", "-qb", "unrelated")
        self.git("commit", "--allow-empty", "-qm", "unrelated")
        self.git("tag", "v9.0.0")
        self.git("checkout", "-q", "--detach", "v0.14.0")
        self.assertEqual(self.select("0.15.0-rc.0"), "v0.14.0")

    def test_candidate_older_than_stable_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "older than reachable stable"):
            self.select("0.12.0")

    def test_shallow_history_is_an_error(self):
        (self.root / ".git/shallow").write_text(self.git("rev-parse", "HEAD") + "\n")
        with self.assertRaisesRegex(ValueError, "full history"):
            self.select("0.15.0-rc.0")

    def test_no_stable_release_returns_no_baseline(self):
        self.git("tag", "-d", "v0.13.0", "v0.14.0")
        self.git("tag", "v0.14.0-rc.0")
        self.assertIsNone(self.select("0.15.0-rc.0"))


if __name__ == "__main__":
    unittest.main()
