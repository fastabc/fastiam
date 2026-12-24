import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from assert_tests import assert_tests


def events(*items):
    return [json.dumps(dict(Action=action, Package=pkg, **({"Test": name} if name else {})))
            for action, pkg, name in items]


class TestEvidence(unittest.TestCase):
    def test_pass(self):
        data = events(("run", "p", "TestLive"), ("run", "p", "TestLive/Parity"),
                      ("pass", "p", "TestLive/Parity"), ("pass", "p", "TestLive"), ("pass", "p", ""))
        self.assertEqual(assert_tests(data, ["TestLive", "TestLive/Parity"]), ["TestLive", "TestLive/Parity"])

    def test_missing_or_skip(self):
        for data in (events(("pass", "p", "")), events(("run", "p", "TestLive"), ("skip", "p", "TestLive"), ("pass", "p", ""))):
            with self.assertRaises(ValueError):
                assert_tests(data, ["TestLive"])

    def test_skipped_descendant(self):
        data = events(("run", "p", "TestLive"), ("run", "p", "TestLive/Parity"),
                      ("skip", "p", "TestLive/Parity"), ("pass", "p", "TestLive"), ("pass", "p", ""))
        with self.assertRaises(ValueError):
            assert_tests(data, ["TestLive"])

    def test_fail_and_ambiguous(self):
        base = events(("run", "p", "TestLive"), ("pass", "p", "TestLive"), ("pass", "p", ""))
        with self.assertRaises(ValueError):
            assert_tests(base + events(("fail", "q", "TestOther")), ["TestLive"])
        with self.assertRaises(ValueError):
            assert_tests(base + events(("run", "q", "TestLive"), ("pass", "q", "TestLive"), ("pass", "q", "")), ["TestLive"])

    def test_truncated_log(self):
        with self.assertRaises(ValueError):
            assert_tests(events(("run", "p", "TestLive"), ("pass", "p", "TestLive")), ["TestLive"])
        with self.assertRaises(ValueError):
            assert_tests(["not JSON"], ["TestLive"])
