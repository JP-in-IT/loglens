import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from loglens import detectors
from loglens.cli import main
from loglens.parsers import parse_auth_log, parse_web_log

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


def auth(lines):
    return list(parse_auth_log(lines, year=2026))


def web(path, ip="203.0.113.60", status=404):
    return f'{ip} - - [25/Oct/2026:10:00:00 -0500] "GET {path} HTTP/1.1" {status} 100 "-" "curl/8.4.0"'


def run(*args):
    buf = io.StringIO()
    with redirect_stdout(buf), redirect_stderr(io.StringIO()):
        code = main(list(args))
    return code, buf.getvalue()


class LoadTests(unittest.TestCase):
    def test_comments_and_blank_lines_are_ignored(self):
        tokens = detectors.load_honeytokens(["# header\n", "\n", "svc_old  # trap\n", "/backup.zip\n"])
        self.assertEqual(tokens, {"svc_old", "/backup.zip"})

    def test_split_by_leading_slash(self):
        users, paths = detectors.split_honeytokens({"svc_old", "/Backup.ZIP/"})
        self.assertEqual(users, {"svc_old"})
        self.assertEqual(paths, {"/backup.zip"})


class HoneytokenUserTests(unittest.TestCase):
    def test_failed_attempt_on_decoy_is_high(self):
        lines = [
            "Oct 25 15:20:41 web01 sshd[1]: Invalid user svc_old from 198.51.100.77 port 1",
            "Oct 25 15:20:42 web01 sshd[1]: Failed password for invalid user svc_old from 198.51.100.77 port 1 ssh2",
        ]
        findings = detectors.detect_honeytoken_users(auth(lines), {"svc_old"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("1 login attempt", findings[0].summary)  # paired sshd lines count once

    def test_successful_login_on_decoy_is_critical(self):
        lines = ["Oct 25 15:21:00 web01 sshd[1]: Accepted password for svc_old from 198.51.100.77 port 1 ssh2"]
        findings = detectors.detect_honeytoken_users(auth(lines), {"svc_old"})
        self.assertEqual(findings[0].severity, "critical")

    def test_real_users_are_not_flagged(self):
        lines = ["Oct 25 08:01:12 web01 sshd[1]: Accepted publickey for jonathan from 192.168.1.20 port 1 ssh2"]
        self.assertEqual(detectors.detect_honeytoken_users(auth(lines), {"svc_old"}), [])

    def test_username_match_is_case_sensitive(self):
        # Linux usernames are case-sensitive, so SVC_OLD is a different account.
        lines = ["Oct 25 15:20:42 web01 sshd[1]: Failed password for SVC_OLD from 198.51.100.77 port 1 ssh2"]
        self.assertEqual(detectors.detect_honeytoken_users(auth(lines), {"svc_old"}), [])

    def test_no_traps_means_no_findings(self):
        lines = ["Oct 25 15:20:42 web01 sshd[1]: Failed password for svc_old from 198.51.100.77 port 1 ssh2"]
        self.assertEqual(detectors.detect_honeytoken_users(auth(lines), set()), [])


class HoneytokenPathTests(unittest.TestCase):
    def setUp(self):
        _, self.traps = detectors.split_honeytokens({"/backup-2019.zip"})

    def flagged(self, path):
        return detectors.detect_honeytoken_paths(list(parse_web_log([web(path)])), self.traps)

    def test_decoy_url_is_high(self):
        findings = self.flagged("/backup-2019.zip")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].rule, "honeytoken_path")

    def test_query_string_case_and_encoding_do_not_evade(self):
        for path in ("/backup-2019.zip?x=1", "/BACKUP-2019.ZIP", "/backup%2D2019.zip", "/backup-2019.zip/"):
            with self.subTest(path=path):
                self.assertEqual(len(self.flagged(path)), 1)

    def test_similar_real_path_is_not_flagged(self):
        self.assertEqual(self.flagged("/backup-2019.zip.html"), [])
        self.assertEqual(self.flagged("/downloads/backup-2019.zip"), [])


class HoneytokenCliTests(unittest.TestCase):
    def test_auth_sample_with_traps_file(self):
        code, out = run(
            "auth", str(SAMPLES / "auth.log"), "--year", "2026", "--format", "json",
            "--honeytokens-file", str(SAMPLES / "honeytokens.txt"),
        )
        hits = [f for f in json.loads(out)["findings"] if f["rule"] == "honeytoken_user"]
        self.assertEqual([h["ip"] for h in hits], ["198.51.100.77"])
        self.assertEqual(code, 1)

    def test_web_sample_with_inline_trap(self):
        code, out = run("web", str(SAMPLES / "access.log"), "--format", "json", "--honeytoken", "/backup-2019.zip")
        rules = {f["rule"] for f in json.loads(out)["findings"]}
        self.assertIn("honeytoken_path", rules)

    def test_without_traps_the_rule_stays_silent(self):
        _, out = run("auth", str(SAMPLES / "auth.log"), "--year", "2026", "--format", "json")
        self.assertNotIn("honeytoken", out)

    def test_missing_traps_file_returns_2(self):
        with tempfile.TemporaryDirectory() as d:
            code, _ = run("auth", str(SAMPLES / "auth.log"), "--honeytokens-file", str(Path(d) / "nope.txt"))
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
