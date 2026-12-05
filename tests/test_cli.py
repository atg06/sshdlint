import contextlib
import io
import json
import os
import tempfile
import unittest

from sshdlint.cli import main


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, text):
        path = os.path.join(self.tmp.name, "sshd_config")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_bad_config_exits_1(self):
        path = self.write("PermitRootLogin yes\n")
        code, out, _ = run([path])
        self.assertEqual(code, 1)
        self.assertIn("HIGH SSHD001", out)

    def test_low_only_exits_0_by_default(self):
        path = self.write("PasswordAuthentication no\nX11Forwarding yes\n")
        code, out, _ = run([path, "--no-defaults"])
        self.assertEqual(code, 0)
        self.assertIn("SSHD008", out)

    def test_fail_on_low(self):
        path = self.write("PasswordAuthentication no\nX11Forwarding yes\n")
        code, _, _ = run([path, "--no-defaults", "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_min_severity_filters_output(self):
        path = self.write("X11Forwarding yes\nPermitRootLogin yes\n")
        _, out, _ = run([path, "--min-severity", "high"])
        self.assertNotIn("SSHD008", out)
        self.assertIn("SSHD001", out)

    def test_json_output(self):
        path = self.write("PermitEmptyPasswords yes\n")
        code, out, _ = run([path, "--format", "json", "--no-defaults"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data[path][0]["rule"], "SSHD002")
        self.assertEqual(data[path][0]["line"], 1)

    def test_clean_config(self):
        path = self.write("PasswordAuthentication no\n")
        code, out, _ = run([path, "--no-defaults"])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_include_visible_with_default_min_severity(self):
        path = self.write("PasswordAuthentication no\nInclude /etc/ssh/sshd_config.d/*.conf\n")
        code, out, _ = run([path, "--no-defaults"])
        self.assertIn("SSHD901", out)
        self.assertEqual(code, 0)

    def test_unreadable_file_does_not_hide_other_results(self):
        good = self.write("PermitRootLogin yes\n")
        missing = os.path.join(self.tmp.name, "nope")
        code, out, err = run([missing, good])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        self.assertIn("SSHD001", out)

    def test_missing_file_exits_2(self):
        code, _, err = run([os.path.join(self.tmp.name, "nope")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_stdin_dash(self):
        # 'sshd -T' prints lower-case keywords; read it from standard input.
        from unittest import mock
        with mock.patch("sys.stdin", io.StringIO("permitrootlogin yes\npasswordauthentication no\n")):
            code, out, _ = run(["-", "--format", "json"])
        self.assertEqual(code, 1)
        rules = [f["rule"] for f in json.loads(out)["-"]]
        self.assertIn("SSHD001", rules)
        self.assertNotIn("SSHD003", rules)


if __name__ == "__main__":
    unittest.main()
