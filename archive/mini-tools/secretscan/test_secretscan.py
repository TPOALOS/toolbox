import os
import tempfile
import unittest

import secretscan

# Fake secrets are assembled at runtime so this file never contains a real-looking token.
FAKE_AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
FAKE_GH = "gh" + "p_" + "a1B2" * 9
FAKE_TG = "123456789" + ":" + "A" * 35


class ScanTextTests(unittest.TestCase):
    def test_detects_aws_key(self):
        res = secretscan.scan_text(f"key = {FAKE_AWS}")
        self.assertEqual([r[1] for r in res], ["aws-access-key"])

    def test_detects_github_token(self):
        res = secretscan.scan_text(FAKE_GH)
        self.assertEqual(res[0][1], "github-token")

    def test_detects_telegram_token(self):
        res = secretscan.scan_text(f"BOT={FAKE_TG}")
        self.assertEqual(res[0][1], "telegram-bot-token")

    def test_detects_generic_assignment(self):
        fake = "abcd" + "1234" + "efgh" + "5678"
        res = secretscan.scan_text('api_key = "' + fake + '"')
        self.assertEqual(res[0][1], "generic-secret")

    def test_placeholder_ignored(self):
        self.assertEqual(secretscan.scan_text('api_key = "your-api-key-here"'), [])
        self.assertEqual(secretscan.scan_text('token = "<paste-token-here>"'), [])

    def test_short_values_ignored(self):
        self.assertEqual(secretscan.scan_text('password = "short"'), [])

    def test_preview_is_masked(self):
        res = secretscan.scan_text(f"x = {FAKE_AWS}")
        self.assertNotIn(FAKE_AWS, res[0][2])


class ScanDirTests(unittest.TestCase):
    def test_walks_and_skips(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".git"))
            with open(os.path.join(d, ".git", "config"), "w") as f:
                f.write(FAKE_AWS)
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write(f"KEY='{FAKE_AWS}'\n")
            with open(os.path.join(d, "bin.dat"), "wb") as f:
                f.write(b"\0\0" + FAKE_AWS.encode())
            res = secretscan.scan_dir(d)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0]["file"].endswith("app.py"))

    def test_ignore_glob(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write(FAKE_AWS)
            self.assertEqual(secretscan.scan_dir(d, ["*.py"]), [])

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(secretscan.main([d]), 0)
            with open(os.path.join(d, "a.txt"), "w") as f:
                f.write(FAKE_AWS)
            self.assertEqual(secretscan.main([d]), 1)


if __name__ == "__main__":
    unittest.main()
