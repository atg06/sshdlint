import unittest

from sshdlint.core import audit_file, audit_text, parse_config, parse_time

HARDENED = """\
# hardened example
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
KexAlgorithms curve25519-sha256
"""


def rules(findings):
    return {f.rule for f in findings}


class ParseTests(unittest.TestCase):
    def test_first_value_wins_and_case_insensitive(self):
        cfg = parse_config("permitrootlogin no\nPermitRootLogin yes\n")
        self.assertEqual(cfg.global_directives["permitrootlogin"].value, "no")

    def test_equals_separator_and_inline_comment(self):
        cfg = parse_config("X11Forwarding=yes   # comment\n")
        self.assertEqual(cfg.global_directives["x11forwarding"].value, "yes")

    def test_match_block_separate(self):
        cfg = parse_config("PasswordAuthentication no\nMatch User bob\n  PasswordAuthentication yes\n")
        self.assertEqual(cfg.global_directives["passwordauthentication"].value, "no")
        self.assertEqual(len(cfg.match_directives), 1)
        self.assertEqual(cfg.match_directives[0].context, "Match User bob")

    def test_match_all_is_a_match_block(self):
        cfg = parse_config("X11Forwarding no\nMatch all\nX11Forwarding yes\n")
        self.assertEqual(cfg.global_directives["x11forwarding"].value, "no")
        self.assertEqual(len(cfg.match_directives), 1)
        self.assertEqual(cfg.match_directives[0].context, "Match all")

    def test_match_all_after_other_block_not_global(self):
        cfg = parse_config("Match User bob\nX11Forwarding no\nMatch all\nX11Forwarding yes\n")
        self.assertNotIn("x11forwarding", cfg.global_directives)
        self.assertEqual([d.context for d in cfg.match_directives], ["Match User bob", "Match all"])

    def test_bom_in_text_is_ignored(self):
        cfg = parse_config("﻿PermitRootLogin yes\n")
        self.assertEqual(cfg.errors, [])
        self.assertEqual(cfg.global_directives["permitrootlogin"].line, 1)

    def test_challenge_response_alias(self):
        cfg = parse_config("ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n")
        self.assertEqual(cfg.global_directives["kbdinteractiveauthentication"].value, "no")

    def test_unparseable_line(self):
        cfg = parse_config("???\n")
        self.assertEqual(len(cfg.errors), 1)

    def test_parse_time(self):
        self.assertEqual(parse_time("120"), 120)
        self.assertEqual(parse_time("2m"), 120)
        self.assertEqual(parse_time("1h30m"), 5400)
        self.assertEqual(parse_time("0"), 0)
        self.assertIsNone(parse_time("abc"))
        self.assertIsNone(parse_time(""))


class RuleTests(unittest.TestCase):
    def test_hardened_config_clean(self):
        findings = [f for f in audit_text(HARDENED) if f.severity != "info"]
        self.assertEqual(findings, [])

    def test_root_login_yes_is_high(self):
        f = [x for x in audit_text("PermitRootLogin yes\n") if x.rule == "SSHD001"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "high")
        self.assertEqual(f[0].line, 1)

    def test_root_login_prohibit_password_ok(self):
        self.assertNotIn("SSHD001", rules(audit_text("PermitRootLogin prohibit-password\n")))
        self.assertNotIn("SSHD001", rules(audit_text("")))

    def test_empty_passwords(self):
        self.assertIn("SSHD002", rules(audit_text("PermitEmptyPasswords yes\n")))

    def test_password_auth_default_reported(self):
        f = [x for x in audit_text("") if x.rule == "SSHD003"]
        self.assertEqual(len(f), 1)
        self.assertIsNone(f[0].line)
        self.assertIn("default", f[0].message)

    def test_no_defaults_mode(self):
        self.assertEqual(audit_text("", include_defaults=False), [])

    def test_various_booleans(self):
        text = ("HostbasedAuthentication yes\nIgnoreRhosts no\nPermitUserEnvironment yes\n"
                "StrictModes no\nX11Forwarding yes\nGatewayPorts clientspecified\n"
                "PubkeyAuthentication no\nLogLevel QUIET\n")
        got = rules(audit_text(text, include_defaults=False))
        for r in ("SSHD004", "SSHD005", "SSHD006", "SSHD007", "SSHD008", "SSHD009",
                  "SSHD010", "SSHD012"):
            self.assertIn(r, got)

    def test_max_auth_tries(self):
        self.assertIn("SSHD030", rules(audit_text("MaxAuthTries 10\n")))
        self.assertNotIn("SSHD030", rules(audit_text("MaxAuthTries 3\n")))
        bad = [f for f in audit_text("MaxAuthTries x\n") if f.rule == "SSHD030"]
        self.assertEqual(bad[0].severity, "info")

    def test_login_grace_time(self):
        self.assertIn("SSHD031", rules(audit_text("LoginGraceTime 2m\n")))
        self.assertIn("SSHD031", rules(audit_text("LoginGraceTime 0\n")))
        self.assertNotIn("SSHD031", rules(audit_text("LoginGraceTime 45s\n")))

    def test_protocol_1(self):
        self.assertIn("SSHD032", rules(audit_text("Protocol 2,1\n")))
        self.assertNotIn("SSHD032", rules(audit_text("Protocol 2\n")))

    def test_weak_ciphers(self):
        f = [x for x in audit_text("Ciphers aes128-ctr,aes256-cbc,3des-cbc\n") if x.rule == "SSHD020"]
        self.assertEqual(len(f), 1)
        self.assertTrue(f[0].message.startswith("Ciphers "))
        self.assertIn("aes256-cbc", f[0].message)
        self.assertIn("3des-cbc", f[0].message)
        self.assertNotIn("aes128-ctr", f[0].message)

    def test_append_prefix_checked_remove_prefix_ignored(self):
        self.assertIn("SSHD021", rules(audit_text("MACs +hmac-sha1\n")))
        self.assertNotIn("SSHD021", rules(audit_text("MACs -hmac-sha1\n")))

    def test_weak_kex_and_hostkey(self):
        got = rules(audit_text("KexAlgorithms diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-rsa\n"))
        self.assertIn("SSHD022", got)
        self.assertIn("SSHD023", got)

    def test_weak_pubkey_accepted_algorithms(self):
        # PubkeyAcceptedKeyTypes is the pre-8.5 name of PubkeyAcceptedAlgorithms
        for key in ("PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes"):
            f = [x for x in audit_text(f"{key} +ssh-rsa,ssh-dss\n") if x.rule == "SSHD024"]
            self.assertEqual(len(f), 1, key)
            self.assertIn("ssh-rsa", f[0].message)
        self.assertNotIn("SSHD024", rules(audit_text("PubkeyAcceptedAlgorithms -ssh-rsa\n")))
        self.assertNotIn("SSHD024", rules(audit_text("PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512\n")))
        got = audit_text("Match User legacy\n  PubkeyAcceptedAlgorithms +ssh-rsa\n")
        self.assertEqual([x.context for x in got if x.rule == "SSHD024"], ["Match User legacy"])

    def test_strong_algos_ok(self):
        got = rules(audit_text("MACs hmac-sha2-256-etm@openssh.com\nHostKeyAlgorithms rsa-sha2-512,ssh-ed25519\n"))
        self.assertNotIn("SSHD021", got)
        self.assertNotIn("SSHD023", got)

    def test_match_block_findings_have_context(self):
        text = "PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n"
        f = [x for x in audit_text(text) if x.rule == "SSHD003"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].context, "Match Address 10.0.0.0/8")
        self.assertEqual(f[0].line, 3)

    def test_include_reported(self):
        f = [x for x in audit_text("Include /etc/ssh/sshd_config.d/*.conf\n") if x.rule == "SSHD901"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "low")

    def test_match_all_override_reported(self):
        text = "X11Forwarding no\nMatch all\n  X11Forwarding yes\n"
        f = [x for x in audit_text(text) if x.rule == "SSHD008"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].context, "Match all")
        self.assertEqual(f[0].line, 3)

    def test_challenge_response_alias_reported(self):
        f = [x for x in audit_text("ChallengeResponseAuthentication yes\n", include_defaults=False)
             if x.rule == "SSHD013"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].line, 1)

    def test_audit_file_with_bom(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sshd_config")
            with open(path, "w", encoding="utf-8-sig") as fh:
                fh.write("PermitRootLogin yes\n")
            findings = audit_file(path)
        f = [x for x in findings if x.rule == "SSHD001"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].line, 1)
        self.assertNotIn("SSHD900", rules(findings))

    def test_sorted_by_severity(self):
        findings = audit_text("X11Forwarding yes\nPermitRootLogin yes\n")
        self.assertEqual(findings[0].severity, "high")


if __name__ == "__main__":
    unittest.main()
