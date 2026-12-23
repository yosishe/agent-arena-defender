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

    def test_odd_answers_do_nothing(self):
        d = defender({"options": [99, "x", -3], "why": ""})
        for r in (out("pc-one", PS), startup("pc-one")):
            d.sysmon(r)
        d.decide()
        self.assertEqual(d.done, {})


if __name__ == "__main__":
    unittest.main()
