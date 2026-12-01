import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import signcheck as sc

HERE = os.path.dirname(os.path.abspath(__file__))
H = "%040x"
DAY = 86400


# --------------------------------------------------------------------------- fake runner helpers

def rec(i, parents=(), letter="N", an="Ann", ae="ann@example.com", cn=None, ce=None, at=1700000000,
        ct=None, gk=""):
    cn = an if cn is None else cn
    ce = ae if ce is None else ce
    ct = at if ct is None else ct
    ps = " ".join(H % p for p in parents)
    fields = [H % i, ps, letter, an, ae, cn, ce, str(at), str(ct), gk]
    out = []
    for f in fields:
        out.append(f if isinstance(f, bytes) else f.encode("utf-8"))
    return b"\x1f".join(out) + b"\x00"


class LazyResult(object):
    def __init__(self, gen, returncode=0, stderr=""):
        self._gen = gen
        self.returncode = returncode
        self.stderr = stderr
        self.pulled = 0

    def chunks(self):
        for c in self._gen:
            self.pulled += 1
            yield c


class FakeGit(object):
    """Injected runner: answers the read-only commands signcheck issues."""

    def __init__(self, log=b"", config=None, shallow=False, empty=False, log_rc=0, log_err="",
                 gitdir_rc=0, chunk=65536, log_result=None):
        self.log = log
        self.config = config or {}
        self.shallow = shallow
        self.empty = empty
        self.log_rc = log_rc
        self.log_err = log_err
        self.gitdir_rc = gitdir_rc
        self.chunk = chunk
        self.log_result = log_result
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        i = 0
        while args[i].startswith("-") or args[i - 1] == "-c":
            i += 1
        sub = args[i]
        rest = args[i + 1:]
        if sub == "rev-parse":
            if "--git-dir" in rest:
                return sc.StaticResult(self.gitdir_rc, b".git\n" if not self.gitdir_rc else b"", "fatal: not a git repository" if self.gitdir_rc else "")
            if "--is-shallow-repository" in rest:
                return sc.StaticResult(0, b"true\n" if self.shallow else b"false\n")
            if "--verify" in rest:
                return sc.StaticResult(1 if self.empty else 0, b"" if self.empty else b"abc\n")
        if sub == "config":
            key = rest[-1]
            if key in self.config:
                return sc.StaticResult(0, (self.config[key] + "\n").encode())
            return sc.StaticResult(1)
        if sub == "log":
            if self.log_result is not None:
                return self.log_result
            return sc.StaticResult(self.log_rc, self.log, self.log_err, chunk=self.chunk)
        raise AssertionError("unexpected git call %r" % (args,))

    def log_calls(self):
        return [c for c in self.calls if "log" in c]


def run_main(argv, runner):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            code = sc.main(argv, runner=runner, stdout=out)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def audit(runner, **kw):
    return sc.audit_repo("repo", runner, **kw)


# --------------------------------------------------------------------------- parsing

class ParseRecordTests(unittest.TestCase):
    def test_valid(self):
        c = sc.parse_record(rec(1, parents=[2], letter="G", gk="ABCD"))
        self.assertEqual(c["status"], "good")
        self.assertTrue(c["valid"])
        self.assertEqual(c["parents"], [H % 2])
        self.assertEqual(c["key"], "ABCD")

    def test_all_status_letters(self):
        expect = {"G": "good", "U": "good-untrusted", "B": "bad", "E": "unknown-key", "X": "expired",
                  "Y": "expired-key", "R": "revoked", "N": "missing"}
        for letter, name in expect.items():
            self.assertEqual(sc.parse_record(rec(1, letter=letter))["status"], name)

    def test_unknown_letter(self):
        c = sc.parse_record(rec(1, letter="Q"))
        self.assertEqual(c["status"], "other")
        self.assertFalse(c["valid"])

    def test_empty_letter_treated_as_other_unsigned(self):
        c = sc.parse_record(rec(1, letter=""))
        self.assertEqual(c["status"], "other")
        self.assertFalse(c["has_signature"])

    def test_malformed_field_count(self):
        self.assertIsNone(sc.parse_record(b"abc\x1fdef\x00"))

    def test_malformed_hash(self):
        self.assertIsNone(sc.parse_record(rec(1).replace((H % 1).encode(), b"zzzz", 1)))

    def test_malformed_time(self):
        self.assertIsNone(sc.parse_record(rec(1, at="notanumber")))

    def test_separator_inside_name_is_malformed_not_crash(self):
        self.assertIsNone(sc.parse_record(rec(1, an="evil\x1fname")))

    def test_odd_names(self):
        c = sc.parse_record(rec(1, an="Zoë \x1b[31m\ttab", ae="z@example.com"))
        self.assertIn("Zoë", c["author_name"])

    def test_invalid_utf8_name(self):
        c = sc.parse_record(rec(1, an=b"bad\xff\xfename"))
        self.assertIn("bad", c["author_name"])

    def test_leading_newline_ok(self):
        self.assertIsNotNone(sc.parse_record(b"\n" + rec(1)))

    def test_sanitize(self):
        self.assertEqual(sc.sanitize("a\x1b[0mb\x00"), "a\\x1b[0mb\\x00")
        self.assertEqual(sc.sanitize("x" * 100, 10), "xxxxxxx...")


class IterRecordTests(unittest.TestCase):
    def test_tiny_chunks(self):
        data = rec(1) + rec(2) + rec(3)
        res = sc.StaticResult(0, data, chunk=5)
        self.assertEqual(len(list(sc.iter_records(res))), 3)

    def test_trailing_without_nul(self):
        res = sc.StaticResult(0, rec(1) + rec(2).rstrip(b"\x00"))
        self.assertEqual(len(list(sc.iter_records(res))), 2)

    def test_oversize_record(self):
        res = sc.StaticResult(0, b"a" * (sc.MAX_RECORD + 10))
        with self.assertRaises(ValueError):
            list(sc.iter_records(res))

    def test_lazy_consumption(self):
        def gen():
            for i in range(100):
                yield rec(i + 1)
        lr = LazyResult(gen())
        it = sc.iter_records(lr)
        next(it)
        self.assertEqual(lr.pulled, 1)


# --------------------------------------------------------------------------- audit logic

class AuditLogicTests(unittest.TestCase):
    def test_counts_and_percentages(self):
        log = rec(1, letter="G") + rec(2, letter="N") + rec(3, letter="B") + rec(4, letter="E") + rec(5, letter="U")
        r = audit(FakeGit(log=log))
        s = r["summary"]
        self.assertEqual(s["commits"], 5)
        self.assertEqual(s["valid"], 2)
        self.assertEqual(s["valid_percent"], 40.0)
        self.assertEqual(s["signed_present"], 4)
        self.assertEqual(s["signed_present_percent"], 80.0)
        self.assertEqual(s["status_counts"]["missing"], 1)
        self.assertEqual(s["status_counts"]["unknown-key"], 1)

    def test_unsigned_merge(self):
        log = rec(3, parents=[1, 2], letter="N") + rec(4, parents=[1, 2], letter="G") + rec(5, parents=[1])
        s = audit(FakeGit(log=log))["summary"]
        self.assertEqual(s["merges"], 2)
        self.assertEqual(s["unsigned_merges"], 1)

    def test_identity_mismatch_email(self):
        log = rec(1, an="Ann", ae="ann@example.com", cn="Bot", ce="bot@example.com")
        r = audit(FakeGit(log=log))
        self.assertEqual(r["summary"]["identity_mismatches"], 1)
        self.assertIn("identity-mismatch", r["commits"][0]["flags"])

    def test_name_only_mismatch(self):
        log = rec(1, an="Ann", ae="ann@example.com", cn="Ann B", ce="ann@example.com")
        r = audit(FakeGit(log=log))
        self.assertIn("name-mismatch", r["commits"][0]["flags"])

    def test_identity_case_and_space_insensitive(self):
        log = rec(1, an="Ann  B", ae="Ann@Example.com", cn="ann b", ce="ann@example.COM")
        self.assertEqual(audit(FakeGit(log=log))["summary"]["identity_mismatches"], 0)

    def test_date_skew(self):
        log = rec(1, at=1700000000, ct=1700000000 + 30 * DAY) + rec(2, at=1700000000, ct=1700000000 - 30 * DAY) + rec(3)
        s = audit(FakeGit(log=log))["summary"]
        self.assertEqual(s["date_skew_commits"], 2)

    def test_date_skew_threshold_and_disabled(self):
        log = rec(1, at=1700000000, ct=1700000000 + 3 * DAY)
        self.assertEqual(audit(FakeGit(log=log), max_skew_days=2)["summary"]["date_skew_commits"], 1)
        self.assertEqual(audit(FakeGit(log=log), max_skew_days=7)["summary"]["date_skew_commits"], 0)
        self.assertEqual(audit(FakeGit(log=log), max_skew_days=0)["summary"]["date_skew_commits"], 0)

    def test_per_author_grouping(self):
        log = (rec(1, letter="G", an="Ann", ae="ann@example.com") + rec(2, letter="N", an="ANN", ae="Ann@example.com")
               + rec(3, letter="G", an="Bob", ae="bob@example.com"))
        r = audit(FakeGit(log=log))
        self.assertEqual(r["authors_total"], 2)
        top = r["authors"][0]
        self.assertEqual((top["commits"], top["valid"], top["missing"], top["valid_percent"]), (2, 1, 1, 50.0))

    def test_max_authors(self):
        log = b"".join(rec(i, ae="u%d@example.com" % i) for i in range(1, 11))
        r = audit(FakeGit(log=log), max_authors=3)
        self.assertEqual(len(r["authors"]), 3)
        self.assertEqual(r["authors_total"], 10)

    def test_list_modes(self):
        log = rec(1, letter="G") + rec(2, letter="N")
        self.assertEqual(len(audit(FakeGit(log=log), list_mode="problems")["commits"]), 1)
        self.assertEqual(len(audit(FakeGit(log=log), list_mode="all")["commits"]), 2)
        self.assertEqual(len(audit(FakeGit(log=log), list_mode="none")["commits"]), 0)

    def test_max_list_omits(self):
        log = b"".join(rec(i) for i in range(1, 21))
        r = audit(FakeGit(log=log), list_mode="all", max_list=5)
        self.assertEqual(len(r["commits"]), 5)
        self.assertEqual(r["commits_omitted"], 15)
        self.assertEqual(r["summary"]["commits"], 20)

    def test_key_shown_for_unknown_key(self):
        r = audit(FakeGit(log=rec(1, letter="E", gk="DEADBEEF")))
        self.assertEqual(r["commits"][0]["key"], "DEADBEEF")

    def test_malformed_counted(self):
        log = rec(1) + b"garbage\x00" + rec(2)
        s = audit(FakeGit(log=log))["summary"]
        self.assertEqual(s["commits"], 2)
        self.assertEqual(s["malformed_records"], 1)

    def test_hostile_names_sanitized_in_output(self):
        log = rec(1, an="evil\x1b[2Jname\x07", ae="e@example.com")
        code, out, err = run_main([], FakeGit(log=log))
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        code, out, err = run_main(["--json"], FakeGit(log=log))
        self.assertNotIn("\x1b", out)
        json.loads(out)


# --------------------------------------------------------------------------- repo states and config

class RepoStateTests(unittest.TestCase):
    def test_empty_repository(self):
        g = FakeGit(empty=True)
        r = audit(g)
        self.assertTrue(r["empty_repository"])
        self.assertEqual(r["summary"]["commits"], 0)
        self.assertIsNone(r["summary"]["valid_percent"])
        self.assertEqual(g.log_calls(), [])
        code, out, err = run_main(["--require-signed"], FakeGit(empty=True))
        self.assertEqual(code, 0)
        self.assertIn("no commits yet", out)

    def test_shallow_note(self):
        r = audit(FakeGit(log=rec(1), shallow=True))
        self.assertTrue(r["shallow"])
        code, out, err = run_main([], FakeGit(log=rec(1), shallow=True))
        self.assertIn("shallow clone", out)

    def test_not_a_repo(self):
        code, out, err = run_main([], FakeGit(gitdir_rc=128))
        self.assertEqual(code, 2)
        self.assertIn("not a usable git repository", err)

    def test_git_log_failure_exit2(self):
        code, out, err = run_main(["nosuchrev"], FakeGit(log_rc=128, log_err="fatal: bad revision 'nosuchrev'"))
        self.assertEqual(code, 2)
        self.assertIn("bad revision", err)

    def test_config_values_and_secret_hidden(self):
        g = FakeGit(log=rec(1), config={"commit.gpgsign": "true", "gpg.format": "ssh",
                                        "user.signingkey": "SUPERSECRETKEYMATERIAL"})
        r = audit(g)
        self.assertTrue(r["config"]["commit.gpgsign"]["value"])
        self.assertEqual(r["config"]["gpg.format"]["value"], "ssh")
        self.assertTrue(r["config"]["user.signingkey"]["set"])
        code, out, err = run_main([], g)
        self.assertNotIn("SUPERSECRETKEYMATERIAL", out + err)
        self.assertIn("set (value hidden)", out)
        code, out, err = run_main(["--json"], g)
        self.assertNotIn("SUPERSECRETKEYMATERIAL", out + err)

    def test_config_unset(self):
        r = audit(FakeGit(log=rec(1)))
        self.assertFalse(r["config"]["commit.gpgsign"]["set"])
        code, out, err = run_main([], FakeGit(log=rec(1)))
        self.assertIn("commit.gpgsign=unset", out)

    def test_gpgsign_false_variants(self):
        r = audit(FakeGit(log=rec(1), config={"commit.gpgsign": "false"}))
        self.assertIs(r["config"]["commit.gpgsign"]["value"], False)

    def test_config_error_does_not_crash(self):
        class Bad(FakeGit):
            def __call__(self, args):
                if "config" in args:
                    return sc.StaticResult(128, b"", "fatal: bad config line 1")
                return FakeGit.__call__(self, args)
        r = audit(Bad(log=rec(1)))
        self.assertIsNone(r["config"]["commit.gpgsign"]["set"])


# --------------------------------------------------------------------------- command construction

class CommandTests(unittest.TestCase):
    def test_log_args(self):
        g = FakeGit(log=rec(1))
        audit(g, rev="main..HEAD", since="2 weeks ago", max_count=25)
        args = g.log_calls()[0]
        self.assertIn("--since=2 weeks ago", args)
        self.assertIn("--max-count=25", args)
        self.assertEqual(args[-2:], ["main..HEAD", "--"])
        self.assertIn("-z", args)
        self.assertIn("--no-pager", args)

    def test_gpg_programs_pinned_by_default(self):
        g = FakeGit(log=rec(1))
        audit(g)
        args = g.log_calls()[0]
        self.assertIn("gpg.program=gpg", args)
        self.assertIn("gpg.ssh.program=ssh-keygen", args)
        self.assertIn("core.hooksPath=/dev/null", args)

    def test_trust_repo_config_removes_pins(self):
        g = FakeGit(log=rec(1))
        audit(g, trust_repo_config=True)
        self.assertNotIn("gpg.program=gpg", g.log_calls()[0])

    def test_only_read_only_subcommands(self):
        g = FakeGit(log=rec(1))
        audit(g, max_count=3)
        subs = set()
        for c in g.calls:
            i = 0
            while c[i].startswith("-") or c[i - 1] == "-c":
                i += 1
            subs.add(c[i])
        self.assertTrue(subs <= {"log", "rev-parse", "config"}, subs)

    def test_option_injection_rejected(self):
        with self.assertRaises(ValueError):
            audit(FakeGit(log=rec(1)), rev="--output=/tmp/x", rev_explicit=True)
        with self.assertRaises(ValueError):
            audit(FakeGit(log=rec(1)), since="--exec=boom")
        code, out, err = run_main(["--since=--bad"], FakeGit(log=rec(1)))
        self.assertEqual(code, 2)

    def test_runner_refuses_write_commands(self):
        r = sc.GitRunner(".")
        for bad in (["commit", "-m", "x"], ["push"], ["--no-pager", "-c", "a=b", "reset", "--hard"], ["config", "x"][:0] + ["checkout", "."]):
            with self.assertRaises(ValueError):
                r(bad)

    def test_default_rev_probe(self):
        g = FakeGit(log=rec(1))
        audit(g)
        self.assertTrue(any("--verify" in c for c in g.calls))
        g2 = FakeGit(log=rec(1))
        audit(g2, rev="v1..v2", rev_explicit=True)
        self.assertFalse(any("--verify" in c for c in g2.calls))


# --------------------------------------------------------------------------- policy and CLI

class PolicyCliTests(unittest.TestCase):
    LOG = rec(1, letter="G") + rec(2, letter="G") + rec(3, letter="N") + rec(4, letter="E")

    def test_no_policy_exits_zero(self):
        self.assertEqual(run_main([], FakeGit(log=self.LOG))[0], 0)

    def test_require_signed_fails(self):
        code, out, err = run_main(["--require-signed"], FakeGit(log=self.LOG))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)

    def test_require_signed_passes(self):
        log = rec(1, letter="G") + rec(2, letter="U")
        self.assertEqual(run_main(["--require-signed"], FakeGit(log=log))[0], 0)

    def test_min_percent(self):
        self.assertEqual(run_main(["--min-signed-percent", "50"], FakeGit(log=self.LOG))[0], 0)
        self.assertEqual(run_main(["--min-signed-percent", "51"], FakeGit(log=self.LOG))[0], 1)

    def test_presence_only(self):
        self.assertEqual(run_main(["--min-signed-percent", "75", "--presence-only"], FakeGit(log=self.LOG))[0], 0)
        self.assertEqual(run_main(["--require-signed", "--presence-only"], FakeGit(log=self.LOG))[0], 1)

    def test_bad_signature_not_valid(self):
        log = rec(1, letter="B")
        self.assertEqual(run_main(["--require-signed"], FakeGit(log=log))[0], 1)
        self.assertEqual(run_main(["--require-signed", "--presence-only"], FakeGit(log=log))[0], 0)

    def test_fail_on_warnings(self):
        log = rec(1, letter="G", parents=[2, 3]) + rec(2, letter="N", parents=[1, 3])
        self.assertEqual(run_main(["--fail-on-warnings"], FakeGit(log=log))[0], 1)
        self.assertEqual(run_main(["--fail-on-warnings"], FakeGit(log=rec(1, letter="G")))[0], 0)

    def test_bad_percent_argument(self):
        self.assertEqual(run_main(["--min-signed-percent", "101"], FakeGit(log=self.LOG))[0], 2)
        self.assertEqual(run_main(["--max", "-1"], FakeGit(log=self.LOG))[0], 2)

    def test_json_output(self):
        code, out, err = run_main(["--json", "--min-signed-percent", "99"], FakeGit(log=self.LOG))
        doc = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(doc["policy"]["passed"])
        self.assertEqual(doc["summary"]["commits"], 4)
        self.assertEqual(doc["tool"], "signcheck")

    def test_text_sections(self):
        code, out, err = run_main([], FakeGit(log=self.LOG))
        for part in ("Commits", "Summary", "Per author", "valid signature", "config:"):
            self.assertIn(part, out)

    def test_missing_directory(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            code = sc.main(["-C", "/nonexistent-dir-for-signcheck-test"], stdout=out)
        self.assertEqual(code, 2)

    def test_gpg_missing_note(self):
        old = os.environ.get("PATH")
        os.environ["PATH"] = ""
        try:
            code, out, err = run_main([], FakeGit(log=rec(1)))
        finally:
            os.environ["PATH"] = old
        self.assertIn("gpg not found", out)


class ScaleTests(unittest.TestCase):
    def test_large_history_streams(self):
        n = 60000

        def gen():
            batch = []
            for i in range(1, n + 1):
                batch.append(rec(i, letter="G" if i % 3 else "N", ae="u%d@example.com" % (i % 50)))
                if len(batch) == 500:
                    yield b"".join(batch)
                    batch = []
            if batch:
                yield b"".join(batch)
        lr = LazyResult(gen())
        g = FakeGit(log_result=lr)
        r = audit(g, list_mode="problems", max_list=10)
        self.assertEqual(r["summary"]["commits"], n)
        self.assertEqual(len(r["commits"]), 10)
        self.assertEqual(r["authors_total"], 50)
        self.assertEqual(r["summary"]["valid"], n - n // 3)

    def test_chunk_boundaries_everywhere(self):
        log = b"".join(rec(i, an="Näme %d" % i) for i in range(1, 30))
        for chunk in (1, 3, 17, 64):
            r = audit(FakeGit(log=log, chunk=chunk))
            self.assertEqual(r["summary"]["commits"], 29, chunk)


# --------------------------------------------------------------------------- real git, throwaway repos

def have_git():
    try:
        subprocess.check_output(["git", "--version"])
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


@unittest.skipUnless(have_git(), "git not available")
class RealGitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="signcheck-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": self.tmp,
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_AUTHOR_NAME": "Ann Example", "GIT_AUTHOR_EMAIL": "ann@example.com",
            "GIT_COMMITTER_NAME": "Ann Example", "GIT_COMMITTER_EMAIL": "ann@example.com",
            "GIT_TERMINAL_PROMPT": "0",
        }
        self.git("init", "-q", "-b", "main", ".")
        # A commit may start background maintenance, which writes to .git while a test is comparing snapshots.
        self.git("config", "maintenance.auto", "false")
        self.git("config", "gc.auto", "0")

    def git(self, *args, **kw):
        env = dict(self.env)
        env.update(kw.pop("env", {}))
        cwd = kw.pop("cwd", self.repo)
        return subprocess.check_output(("git",) + args, cwd=cwd, env=env, stderr=subprocess.STDOUT,
                                       input=kw.pop("input", None)).decode()

    def commit(self, msg, *extra, **kw):
        env = kw.get("env")
        return self.git("commit", "-q", "--allow-empty", "-m", msg, *extra, env=env or {})

    def run_cli(self, *argv, **kw):
        runner = sc.GitRunner(kw.get("repo", self.repo), env=self.env)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            code = sc.main(list(argv) + ["-C", kw.get("repo", self.repo)], runner=runner, stdout=out)
        return code, out.getvalue(), err.getvalue()

    def test_empty_repo(self):
        code, out, err = self.run_cli("--require-signed", "--json")
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertTrue(doc["empty_repository"])

    def test_unsigned_commits_and_policy(self):
        self.commit("one")
        self.commit("two")
        code, out, err = self.run_cli("--json")
        doc = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(doc["summary"]["commits"], 2)
        self.assertEqual(doc["summary"]["status_counts"], {"missing": 2})
        self.assertEqual(self.run_cli("--require-signed")[0], 1)
        self.assertEqual(self.run_cli("--min-signed-percent", "0")[0], 0)

    def test_range_since_max(self):
        for i in range(5):
            self.commit("c%d" % i)
        self.assertEqual(json.loads(self.run_cli("--json", "--max", "3")[1])["summary"]["commits"], 3)
        self.assertEqual(json.loads(self.run_cli("HEAD~2..HEAD", "--json")[1])["summary"]["commits"], 2)
        self.assertEqual(json.loads(self.run_cli("--since", "2099-01-01", "--json")[1])["summary"]["commits"], 0)

    def test_bad_revision_exit2(self):
        self.commit("one")
        code, out, err = self.run_cli("no-such-branch")
        self.assertEqual(code, 2)

    def test_merge_and_mismatch_and_skew(self):
        self.commit("base")
        self.git("checkout", "-q", "-b", "side")
        self.commit("side work")
        self.git("checkout", "-q", "main")
        self.commit("main work")
        self.git("merge", "-q", "--no-ff", "-m", "merge side", "side", env={
            "GIT_COMMITTER_NAME": "Merge Bot", "GIT_COMMITTER_EMAIL": "bot@example.com"})
        self.commit("old author date", env={"GIT_AUTHOR_DATE": "2020-01-01T00:00:00 +0000",
                                            "GIT_COMMITTER_DATE": "2021-01-01T00:00:00 +0000"})
        doc = json.loads(self.run_cli("--json")[1])
        s = doc["summary"]
        self.assertEqual(s["merges"], 1)
        self.assertEqual(s["unsigned_merges"], 1)
        self.assertEqual(s["identity_mismatches"], 1)
        self.assertEqual(s["date_skew_commits"], 1)
        self.assertEqual(self.run_cli("--fail-on-warnings")[0], 1)

    def test_odd_author_names(self):
        self.commit("odd", env={"GIT_AUTHOR_NAME": "Zoë \x1b[31mRed\ttab ‮", "GIT_AUTHOR_EMAIL": "z@example.com"})
        code, out, err = self.run_cli("--list", "all")
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)
        doc = json.loads(self.run_cli("--json")[1])
        self.assertEqual(doc["summary"]["commits"], 1)

    def test_shallow_clone(self):
        for i in range(4):
            self.commit("c%d" % i)
        clone = os.path.join(self.tmp, "clone")
        self.git("clone", "-q", "--depth", "2", "file://" + self.repo, clone, cwd=self.tmp)
        code, out, err = self.run_cli("--json", repo=clone)
        doc = json.loads(out)
        self.assertTrue(doc["shallow"])
        self.assertEqual(doc["summary"]["commits"], 2)

    def test_config_reporting_hides_key(self):
        self.git("config", "commit.gpgsign", "true")
        self.git("config", "gpg.format", "ssh")
        self.git("config", "user.signingkey", "/home/someone/.ssh/PRIVATEKEYPATH")
        self.commit("x", "--no-gpg-sign")
        code, out, err = self.run_cli()
        self.assertIn("commit.gpgsign=true", out)
        self.assertIn("gpg.format=ssh", out)
        self.assertNotIn("PRIVATEKEYPATH", out + err)

    def test_repo_is_not_modified(self):
        self.commit("one")
        before = self.snapshot()
        self.run_cli("--list", "all", "--json")
        self.run_cli("--require-signed")
        self.assertEqual(before, self.snapshot())

    def snapshot(self):
        items = []
        for root, dirs, files in os.walk(os.path.join(self.repo, ".git")):
            for f in sorted(files):
                p = os.path.join(root, f)
                st = os.stat(p)
                items.append((p, st.st_size, st.st_mtime))
        return sorted(items)

    def test_hooks_not_run(self):
        hooks = os.path.join(self.repo, ".git", "hooks")
        marker = os.path.join(self.tmp, "hook-ran")
        for name in ("post-checkout", "post-commit", "reference-transaction", "pre-auto-gc"):
            p = os.path.join(hooks, name)
            with open(p, "w") as fh:
                fh.write("#!/bin/sh\ntouch '%s'\n" % marker)
            os.chmod(p, 0o755)
        self.git("config", "core.hooksPath", hooks)
        self.git("-c", "core.hooksPath=/dev/null", "commit", "-q", "--allow-empty", "-m", "x")
        self.run_cli("--json")
        self.assertFalse(os.path.exists(marker))

    def craft_fake_signed_commit(self):
        tree = self.git("write-tree").strip()
        body = ("tree %s\nauthor Ann <ann@example.com> 1700000000 +0000\n"
                "committer Ann <ann@example.com> 1700000000 +0000\n"
                "gpgsig -----BEGIN PGP SIGNATURE-----\n \n fakefakefake\n -----END PGP SIGNATURE-----\n\nmsg\n" % tree)
        sha = self.git("hash-object", "-t", "commit", "-w", "--stdin", input=body.encode()).strip()
        self.git("update-ref", "refs/heads/main", sha)

    def test_repo_gpg_program_not_executed(self):
        marker = os.path.join(self.tmp, "gpg-ran")
        prog = os.path.join(self.tmp, "evil-gpg")
        with open(prog, "w") as fh:
            fh.write("#!/bin/sh\ntouch '%s'\nexit 1\n" % marker)
        os.chmod(prog, 0o755)
        self.craft_fake_signed_commit()
        self.git("config", "gpg.program", prog)
        self.git("config", "gpg.openpgp.program", prog)
        # control: unpinned git log does run the repo-configured program
        self.git("log", "--format=%G?")
        if not os.path.exists(marker):
            self.skipTest("this git version did not invoke gpg.program for verification")
        os.remove(marker)
        code, out, err = self.run_cli("--json")
        doc = json.loads(out)
        self.assertFalse(os.path.exists(marker), "repo-configured gpg.program was executed")
        self.assertEqual(doc["summary"]["commits"], 1)
        self.assertEqual(doc["summary"]["signed_present"] + doc["summary"]["status_counts"].get("missing", 0), 1)

    def test_ssh_signed_commits(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not available")
        key = os.path.join(self.tmp, "k")
        subprocess.check_call(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test@example.com", "-f", key])
        with open(key + ".pub") as fh:
            pub = fh.read().split()
        allowed = os.path.join(self.tmp, "allowed")
        with open(allowed, "w") as fh:
            fh.write("test@example.com %s %s\n" % (pub[0], pub[1]))
        self.git("config", "gpg.format", "ssh")
        self.git("config", "user.signingkey", key + ".pub")
        self.git("config", "gpg.ssh.allowedSignersFile", allowed)
        try:
            self.git("commit", "-q", "--allow-empty", "-S", "-m", "signed one")
        except subprocess.CalledProcessError:
            self.skipTest("git cannot make ssh signatures here")
        self.commit("unsigned two", "--no-gpg-sign")
        code, out, err = self.run_cli("--json")
        doc = json.loads(out)
        counts = doc["summary"]["status_counts"]
        if "missing" == list(counts)[0] and counts.get("missing") == 2:
            self.skipTest("this git cannot verify ssh signatures")
        self.assertEqual(counts.get("missing"), 1)
        self.assertEqual(doc["summary"]["signed_present"], 1)
        self.assertEqual(self.run_cli("--require-signed")[0], 1)
        self.assertEqual(self.run_cli("--min-signed-percent", "50", "--presence-only")[0], 0)

    def test_subprocess_entry_point(self):
        self.commit("one")
        r = subprocess.run([sys.executable, os.path.join(HERE, "signcheck.py"), "-C", self.repo, "--json"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout.decode())["summary"]["commits"], 1)


if __name__ == "__main__":
    unittest.main()
