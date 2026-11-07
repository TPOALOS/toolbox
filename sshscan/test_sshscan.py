import unittest

import sshscan

LOG = """\
Nov  7 03:00:01 host sshd[1]: Failed password for root from 203.0.113.5 port 4000 ssh2
Nov  7 03:00:03 host sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 4001 ssh2
Nov  7 03:00:05 host sshd[1]: Failed password for root from 203.0.113.5 port 4002 ssh2
Nov  7 03:01:00 host sshd[2]: Failed password for murat from 198.51.100.7 port 5000 ssh2
Nov  7 03:02:00 host sshd[3]: Accepted password for murat from 198.51.100.7 port 5001 ssh2
Nov  7 03:03:00 host sshd[4]: Failed password for invalid user test from 2001:db8::1 port 22 ssh2
Nov  7 03:04:00 host CRON[5]: pam_unix(cron:session): session opened
""".splitlines()


class AnalyzeTests(unittest.TestCase):
    def test_counts_only_failed_passwords(self):
        attempts, _ = sshscan.analyze(LOG)
        self.assertEqual(attempts["203.0.113.5"], 3)
        self.assertEqual(attempts["198.51.100.7"], 1)
        self.assertEqual(sum(attempts.values()), 5)

    def test_ipv6_parsed(self):
        attempts, _ = sshscan.analyze(LOG)
        self.assertEqual(attempts["2001:db8::1"], 1)

    def test_invalid_user_name_captured(self):
        _, users = sshscan.analyze(LOG)
        self.assertIn("admin", users["203.0.113.5"])

    def test_report_flags_threshold(self):
        rep = sshscan.build_report(LOG, threshold=3)
        top = rep["rows"][0]
        self.assertEqual(top["ip"], "203.0.113.5")
        self.assertTrue(top["flagged"])
        self.assertFalse(rep["rows"][1]["flagged"])
        self.assertEqual(rep["total_failed"], 5)
        self.assertEqual(rep["unique_ips"], 3)

    def test_empty_log(self):
        rep = sshscan.build_report([])
        self.assertEqual(rep["rows"], [])
        self.assertEqual(rep["total_failed"], 0)


if __name__ == "__main__":
    unittest.main()
