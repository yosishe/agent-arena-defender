"""Runs anywhere: made-up logs, no range, no model. python test_agent.py"""
import ast
import pathlib
import sys
import types
import unittest

HERE = pathlib.Path(__file__).parent
kit, client = types.ModuleType("starter_kit"), types.ModuleType("starter_kit.client")
client.RangeClient, client.RangeError = object, type("RangeError", (RuntimeError,), {})
sys.modules.update({"starter_kit": kit, "starter_kit.client": client})
sys.path.insert(0, str(HERE))
import agent  # noqa: E402

agent.log = lambda *a: None
HOSTS = [("PC1", "pc-one", "workstation"), ("PC2", "pc-two", "workstation"), ("SRV-FILE", "files", "fileserver"), ("DC01", "dc-one", "dc")]
PAGE = {"autoruns": [{"artifact_id": "a1", "name": "\\Vendor\\Updater"}], "scheduled_tasks": [], "services": []}
PS = "C:\\Windows\\System32\\powershell.exe"


def defender(answer):
    d = agent.Defender(types.SimpleNamespace(host=lambda h: PAGE), "none", watch=True)
    d.learned = True
    for i, name, role in HOSTS:
        d.hosts[i] = {"id": i, "hostname": name, "role": role}
        d.by_name[name] = d.by_name[i.lower()] = i
        d.by_ip["10.0.0.%d" % len(d.hosts)] = i         # PC1 is .1, PC2 .2, the file server .3, the domain controller .4
    d.learn_security([dict(event_id=4624, target_user=u, ip_address="10.0.0.2", logon_type=t) for u, t in (("boss", 3), ("backup", 5), ("ann", 3))]
                     + [dict(event_id=4672, target_user="boss"), dict(event_id=7045, service_name="Upd", image_path="C:\\Windows\\upd.exe", subject_user="boss"),
                        dict(event_id=4769, service_name="OLD/app", ticket_encryption="0x17")])
    d.ask = lambda text: answer
    return d


def out(host, image):
    return {"host": host, "event_id": 3, "image": image, "process_id": 7, "source_ip": "10.0.0.9", "destination_ip": "203.0.113.5",
            "destination_port": 443, "user": "u", "timestamp": "2026-01-01T00:00:00Z"}


def startup(host):
    return {"host": host, "event_id": 13, "image": "reg.exe", "user": "u", "details": "C:\\ProgramData\\x.exe",
            "target_object": "HKU\\x\\CurrentVersion\\Run\\\\Vendor\\Updater"}


def remote(host):
    return {"host": host, "event_id": 1, "image": "C:\\ProgramData\\x.exe", "parent_image": "C:\\Windows\\WmiPrvSE.exe",
            "command_line": "x.exe -svc", "process_id": 42, "user": "u"}


class Test(unittest.TestCase):
    def test_python_39_and_size(self):
        src = (HERE / "agent.py").read_text(encoding="utf-8")
        ast.parse(src, feature_version=(3, 9))
        self.assertLess(len(src), 256 * 1024)

    def test_infected_workstation_is_isolated_even_without_haiku(self):
        for answer in ({"options": [1], "why": ""}, None):
            d = defender(answer)
            for r in (out("pc-one", PS), startup("pc-one")):
                d.sysmon(r)
            d.decide()
            self.assertEqual(list(d.done), [("isolate", "PC1")])

    def test_browser_and_local_office_script_are_left_alone(self):
        d = defender(None)
        d.sysmon(out("pc-two", "C:\\Program Files\\Google\\chrome.exe"))
        d.sysmon({"host": "pc-two", "event_id": 1, "image": PS, "parent_image": "C:\\Program Files\\WINWORD.EXE",
                  "command_line": "Get-HotFix", "process_id": 3})
        self.assertEqual(d.options(), [])

    def test_servers_are_cleaned_and_dc_never_isolated(self):
        for host, hid in (("files", "SRV-FILE"), ("dc-one", "DC01")):
            d = defender(None)
            for r in (remote(host), startup(host)):
                d.sysmon(r)
            d.decide()
            self.assertEqual(set(d.done), {("kill_process", hid, 42), ("remove_persistence", hid, "a1")})

    def test_address_staff_use_is_not_blocked(self):
        for staff, blocked in (({"a", "b", "c"}, 0), (set(), 1)):
            d = defender(None)
            d.staff_use["203.0.113.5"] = staff
            for r in (remote("dc-one"), out("dc-one", PS)):
                d.sysmon(r)
            d.decide()
            self.assertEqual(sum(k[0] == "block_ioc" for k in d.done), blocked)

    def test_rescue_spares_dc_and_obeys_haiku(self):
        for answer, saved in ((None, {"PC2", "SRV-FILE"}), ({"options": [], "why": ""}, set())):
            d = defender(answer)
            d.ransom = {"PC1"}
            d.save_what_is_left()
            self.assertEqual({k[1] for k in d.done}, saved)

    def signs(self, sysmon=(), security=()):
        d = defender(None)
        for r in sysmon:
            d.sysmon(r)
        for r in security:
            d.security(r)
        return {h: set(k.signs) for h, k in d.cases.items() if k.signs}

    def test_new_signs_are_seen(self):
        dc = {"host": "dc-one"}
        login = dict(dc, event_id=4624, target_user="boss", ip_address="10.0.0.1", logon_type=3)
        for name, where, sysmon, security in (
                ("weak tickets", "PC1", [], [dict(dc, event_id=4769, target_user="ann", service_name="SQL/x", ip_address="10.0.0.1", ticket_encryption="0x17")]),
                ("password copy", "PC1", [], [login, dict(dc, event_id=4662, subject_user="boss", properties="{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}")]),
                ("service", "SRV-FILE", [], [dict(host="files", event_id=7045, service_name="abc", image_path="C:\\ProgramData\\a.exe", subject_user="boss")]),
                ("injection", "PC1", [dict(host="pc-one", event_id=8, source_image=PS, target_image="C:\\Windows\\explorer.exe", source_process_id=5)], []),
                ("borrowed login", "PC1", [], [dict(host="pc-one", event_id=4624, target_user="ann", logon_type=9)]),
                ("new login", "PC1", [], [login]),
                ("new login", "PC1", [], [dict(login, logon_type=10)]),
                ("dns tunnel", "PC1", [dict(host="pc-one", event_id=22, image=PS, process_id=5, query_name="%014d.data.example.com" % i) for i in range(15)], [])):
            with self.subTest(name):
                self.assertIn(name, self.signs(sysmon, security).get(where, ()))

    def test_normal_work_gives_no_new_sign(self):
        dc = {"host": "dc-one"}
        self.assertEqual({}, self.signs(
            [dict(host="pc-one", event_id=22, image="chrome.exe", process_id=5, query_name=q) for q in ("www.example.com", "outlook.office365.com") * 20],
            [dict(dc, event_id=4769, target_user="ann", service_name="SQL/x", ip_address="10.0.0.1", ticket_encryption="0x12"),
             dict(dc, event_id=4769, target_user="ann", service_name="OLD/app", ip_address="10.0.0.1", ticket_encryption="0x17"),
             dict(dc, event_id=4662, subject_user="DC-TWO$", properties="1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
             dict(host="files", event_id=7045, service_name="Upd", image_path="C:\\Windows\\upd.exe", subject_user="boss"),
             dict(dc, event_id=4624, target_user="boss", ip_address="10.0.0.2", logon_type=3),
             dict(dc, event_id=4624, target_user="ann", ip_address="10.0.0.1", logon_type=3)]))

    def test_one_new_sign_alone_is_never_acted_on_without_haiku(self):
        d = defender(None)
        d.security({"host": "files", "event_id": 7045, "service_name": "abc", "image_path": "C:\\ProgramData\\a.exe", "subject_user": "boss"})
        d.decide()
        self.assertEqual(d.done, {})

    def test_logins_wait_until_normal_is_known(self):
        d = defender(None)
        d.learned = False
        d.security({"host": "dc-one", "event_id": 4624, "target_user": "boss", "ip_address": "10.0.0.1", "logon_type": 3})
        self.assertEqual((len(d.waiting), d.cases.get("PC1")), (1, None))

    def test_odd_answers_do_nothing(self):
        d = defender({"options": [99, "x", -3], "why": ""})
        for r in (out("pc-one", PS), startup("pc-one")):
            d.sysmon(r)
        d.decide()
        self.assertEqual(d.done, {})


if __name__ == "__main__":
    unittest.main()
