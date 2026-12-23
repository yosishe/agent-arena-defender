"""Fake accounts and machines: one touch is enough, and it must point at the right target."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settings
from case_file import CaseFile

NORMAL = [dict(kind="auth", tick=1, user="amy", src_ip="host:desk", host="mail", success=True)]


def points(*events, **changes):
    f = CaseFile(settings.make(**{"tripwires": ["srv-backup", "old-admin"], **changes}), NORMAL)
    f.add([dict(tick=2, **e) for e in events], now=2)
    return {k: c.points for k, c in f.cases().items()}


class Tripwires(unittest.TestCase):
    def test_machine_that_connects_to_a_fake_server_is_isolated(self):
        e = dict(kind="conn", src_ip="host:desk", dst_host="srv-backup", port=445)
        self.assertGreaterEqual(points(e)["isolate_host", "desk"], 2)
        self.assertLess(points(e, tripwires=[])["isolate_host", "desk"], 2)

    def test_outside_address_that_tries_a_fake_account_is_blocked(self):
        p = points(dict(kind="auth", user="old-admin", src_ip="203.0.113.7", host="mail", success=False))
        self.assertGreaterEqual(p["block_ip", "203.0.113.7"], 2)
        self.assertNotIn(("isolate_host", "mail"), p)            # the machine it knocked on did nothing wrong

    def test_failed_login_does_not_lock_the_named_employee(self):
        p = points(dict(kind="auth", user="amy", src_ip="203.0.113.7", host="srv-backup", success=False))
        self.assertLess(p.get(("disable_account", "amy"), 0), 2)

    def test_the_fake_server_itself_is_not_isolated(self):
        p = points(dict(kind="auth", user="amy", src_ip="host:desk", host="srv-backup", success=True))
        self.assertGreaterEqual(p["disable_account", "amy"], 2)
        self.assertNotIn(("isolate_host", "srv-backup"), p)

    def test_ordinary_work_touches_nothing(self):
        self.assertEqual(points(dict(kind="auth", user="amy", src_ip="host:desk", host="mail", success=True)), {})


if __name__ == "__main__":
    unittest.main()
