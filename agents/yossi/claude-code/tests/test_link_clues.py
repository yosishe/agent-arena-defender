"""The rules that connect clues on different targets."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settings
from case_file import CaseFile


def login(tick, user, src, host):
    return dict(kind="auth", tick=tick, user=user, src_ip=src, host=host, success=True)


def upload(tick, ip="203.0.113.7", host="files"):
    return dict(kind="transfer", tick=tick, host=host, dst_ip=ip, bytes=1000)


NORMAL = [login(1, "amy", "host:desk", "mail"), login(1, "bob", "host:desk2", "mail")]


def points(events, recording=NORMAL, **changes):
    f = CaseFile(settings.make(**changes), recording)
    f.add(events, now=10)
    return {k: c.points for k, c in f.cases().items()}


class LinkClues(unittest.TestCase):
    def test_familiar_server_from_another_desk_then_upload(self):
        ip = "10.0.0.7"
        normal = NORMAL + [login(t, "bob", ip, "desk2") for t in range(1, 5)]
        entry = login(5, "amy", ip, "mail")
        sent = upload(6, host="mail")
        target = ("isolate_host", "mail")
        self.assertEqual(points([entry, sent], normal)[target], 2)
        self.assertEqual(points([entry, sent], normal, link_clues=False)[target], 1)
        self.assertEqual(points([{**entry, "user": "bob"}, sent], normal)[target], 1)
        self.assertEqual(points([upload(4, host="mail"), entry], normal)[target], 1)

    def test_only_distinct_unfamiliar_connections_count_toward_spread(self):
        ip = "10.0.0.7"
        normal = [login(t, "bob", ip, "desk2") for t in range(1, 5)]
        known = dict(kind="conn", tick=5, src_ip=ip, dst_host="mail", port=443)
        events = [{**known, "dst_host": h} for h in ("mail", "a", "a", "b", "c", "d")]
        target = ("isolate_host", "desk2")
        self.assertNotIn(target, points(events[:4], normal + [known]))
        self.assertEqual(points(events[:5], normal + [known])[target], 1)
        self.assertEqual(points(events, normal + [known])[target], 2)
        self.assertNotIn(target, points(events, normal[:1]))

    def test_single_event_never_justifies_action(self):
        for event in (login(2, "new", "host:desk", "files"), login(2, "new", "192.0.2.1", "files"),
                      dict(kind="group_change", tick=2, user="new", host="files", group="Administrators"),
                      {**upload(2), "bytes": 50_000_000}):
            self.assertEqual(max(points([event]).values()), 1, event)

    def test_first_login_then_upload_is_one_story(self):
        story = [login(2, "amy", "host:desk", "files"), upload(3)]
        for target in (("isolate_host", "files"), ("disable_account", "amy"), ("block_ip", "203.0.113.7")):
            self.assertGreaterEqual(points(story)[target], 2, target)
            self.assertLess(points(story, link_clues=False).get(target, 0), 2, target)

    def test_upload_before_the_login_is_not_blamed_on_it(self):
        self.assertEqual(points([upload(2), login(3, "amy", "host:desk", "files")])["isolate_host", "files"], 1)

    def test_two_newcomers_nobody_is_locked_out(self):
        p = points([login(2, "amy", "host:desk", "files"), login(2, "bob", "host:desk2", "files"), upload(4)])
        self.assertEqual((p["disable_account", "amy"], p["disable_account", "bob"]), (1, 1))

    def test_stolen_password_is_locked_when_it_comes_back(self):
        path = dict(kind="conn", tick=2, src_ip="host:desk", dst_host="files", port=445)
        tool = dict(kind="proc", tick=2, host="desk", user="amy2", name="odd.exe")
        back = [login(2, "amy", "host:desk", "mail"), path, tool, login(6, "amy", "192.0.2.5", "laptop")]
        self.assertGreaterEqual(points(back)["disable_account", "amy"], 2)
        self.assertEqual(points(back[:3])["disable_account", "amy"], 1)      # a known user of that machine: one clue only

    def test_two_new_addresses(self):
        self.assertEqual(points([upload(2), upload(3, "203.0.113.8")])["isolate_host", "files"], 2)

    def test_one_person_two_machines_both_sending(self):
        events = [login(2, "amy", "host:desk", "mail"), upload(3, host="mail"), upload(4, "203.0.113.8", "desk")]
        p = points(events)
        for target in (("isolate_host", "mail"), ("isolate_host", "desk"), ("disable_account", "amy")):
            self.assertGreaterEqual(p[target], 2, target)
        self.assertLess(points(events[:2])["isolate_host", "mail"], 2)


if __name__ == "__main__":
    unittest.main()
