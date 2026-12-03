import io
import json
import os
import stat
import tempfile
import unittest

import llmredact as lr


def kinds(text):
    return [k for _, _, k in lr.find(text)]


class FindTests(unittest.TestCase):
    def test_emails_and_phones(self):
        self.assertEqual(kinds("write to ayse.kaya@example.com.tr"), ["EMAIL"])
        for p in ["+90 532 123 45 67", "0532 123 45 67", "(212) 555-0147", "+44 20 7946 0958", "05321234567", "+905321234567"]:
            self.assertEqual(kinds("call " + p + " now"), ["PHONE"], p)

    def test_checked_numbers_only_when_valid(self):
        self.assertEqual(kinds("TC: 10000000146"), ["ID"])
        self.assertEqual(kinds("TC: 10000000147"), [])                        # wrong check digit
        self.assertEqual(kinds("IBAN TR33 0006 1005 1978 6457 8413 26"), ["IBAN"])
        self.assertEqual(kinds("IBAN TR33 0006 1005 1978 6457 8413 27"), [])
        self.assertEqual(kinds("card 4111 1111 1111 1111"), ["CARD"])
        self.assertEqual(kinds("card 4111 1111 1111 1112"), [])

    def test_ordinary_numbers_stay(self):
        for t in ["on 2026-12-03 at 14:05", "version 3.12.1", "order 1234567", "price 1,299.90", "ISBN 978-3-16-148410-0", "account 12345678901234"]:
            self.assertEqual(kinds(t), [], t)

    def test_secrets(self):
        self.assertEqual(kinds("key sk-ant-" + "a1B2" * 10), ["SECRET"])
        self.assertEqual(kinds("AWS AKIAIOSFODNN7EXAMPLE"), ["SECRET"])
        self.assertEqual(kinds('password = "hunter2hunter"'), ["SECRET"])
        self.assertEqual(kinds("postgres://app:s3cret@db.internal/app"), ["SECRET"])
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        self.assertEqual(kinds("Bearer " + jwt), ["JWT"])
        key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"
        self.assertEqual(kinds(key), ["KEY"])

    def test_addresses(self):
        self.assertEqual(kinds("from 192.168.1.20 to 10.0.0.1"), ["IP", "IP"])
        self.assertEqual(kinds("localhost 127.0.0.1 and 999.1.1.1"), [])
        self.assertEqual(kinds("v6 2001:db8::1 here"), ["IP"])

    def test_the_password_part_only(self):
        text = "postgres://app:s3cret@db.internal/app"
        clean, _, _ = lr.redact(text)
        self.assertEqual(clean, "postgres://app:[SECRET_1]@db.internal/app")


class RoundTripTests(unittest.TestCase):
    TEXT = "Ayşe (ayse@example.com, +90 532 123 45 67) wrote to bob@example.org. Ayşe again: ayse@example.com"

    def test_same_value_same_placeholder(self):
        clean, m, found = lr.redact(self.TEXT)
        self.assertEqual(clean.count("[EMAIL_1]"), 2)
        self.assertIn("[EMAIL_2]", clean)
        self.assertIn("[PHONE_1]", clean)
        self.assertNotIn("example.com", clean)
        self.assertEqual(len(found), 4)

    def test_restore(self):
        clean, m, _ = lr.redact(self.TEXT)
        answer = "Reply to [EMAIL_1] and copy [EMAIL_2]; unknown [EMAIL_9]."
        back, unknown = lr.restore(answer, m)
        self.assertEqual(back, "Reply to ayse@example.com and copy bob@example.org; unknown [EMAIL_9].")
        self.assertEqual(unknown, ["[EMAIL_9]"])
        self.assertEqual(lr.restore(clean, m)[0], self.TEXT)

    def test_a_kept_map_goes_on_counting(self):
        _, m, _ = lr.redact("a@example.com")
        clean, m, _ = lr.redact("b@example.com and a@example.com", m)
        self.assertEqual(clean, "[EMAIL_2] and [EMAIL_1]")


class CliTests(unittest.TestCase):
    def run_cli(self, args, text=""):
        out = io.StringIO()
        code = lr.main(args, stdin=io.StringIO(text), out=out)
        return code, out.getvalue()

    def test_redact_and_restore_with_a_map(self):
        with tempfile.TemporaryDirectory() as d:
            mp = os.path.join(d, "map.json")
            code, clean = self.run_cli(["redact", "--map", mp], "mail me: me@example.com")
            self.assertEqual((code, clean), (0, "mail me: [EMAIL_1]"))
            self.assertEqual(stat.S_IMODE(os.stat(mp).st_mode), 0o600)
            code, back = self.run_cli(["restore", "--map", mp], "Sure, [EMAIL_1].")
            self.assertEqual((code, back), (0, "Sure, me@example.com."))

    def test_check_exit_codes(self):
        self.assertEqual(self.run_cli(["check"], "nothing here")[0], 0)
        code, text = self.run_cli(["check", "--json"], "x@example.com and 10.1.2.3")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(text)["found"], {"EMAIL": 1, "IP": 1})

    def test_only_some_kinds(self):
        self.assertEqual(self.run_cli(["redact", "--only", "ip"], "x@example.com 10.1.2.3")[1], "x@example.com [IP_1]")
        self.assertEqual(self.run_cli(["redact", "--only", "nope"], "x")[0], 2)

    def test_a_bad_map(self):
        with tempfile.TemporaryDirectory() as d:
            mp = os.path.join(d, "map.json")
            with open(mp, "w") as fh:
                fh.write('{"items": [1]}')
            self.assertEqual(self.run_cli(["restore", "--map", mp], "x")[0], 2)


if __name__ == "__main__":
    unittest.main()
