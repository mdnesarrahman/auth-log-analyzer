import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from analyze import analyze  # noqa: E402

SAMPLE = os.path.join(HERE, os.pardir, "sample", "auth.log")


def line(result, user, ip):
    return f"Jan 10 09:00:00 h sshd[1]: {result} password for {user} from {ip} port 22 ssh2"


class AnalyzeTests(unittest.TestCase):
    def test_sample(self):
        with open(SAMPLE, encoding="utf-8") as handle:
            found = {(f["type"], f["ip"]) for f in analyze(handle)}
        self.assertEqual(found, {
            ("success-after-failures", "198.51.100.7"),
            ("brute-force", "198.51.100.7"),
            ("brute-force", "192.0.2.10"),
            ("user-enumeration", "192.0.2.10"),
        })

    def test_below_threshold_is_quiet(self):
        self.assertEqual(analyze([line("Failed", "a", "192.0.2.1")] * 4), [])

    def test_success_before_failures_is_not_flagged_high(self):
        lines = [line("Accepted", "a", "192.0.2.1")] + [line("Failed", "a", "192.0.2.1")] * 5
        self.assertEqual([f["type"] for f in analyze(lines)], ["brute-force"])

    def test_username_cannot_fake_source_ip(self):
        lines = [line("Failed", "invalid user x from 203.0.113.9 port 1 ssh2", "192.0.2.1")] * 5
        self.assertEqual({f["ip"] for f in analyze(lines)}, {"192.0.2.1"})


if __name__ == "__main__":
    unittest.main()
