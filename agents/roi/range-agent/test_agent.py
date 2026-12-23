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
agent.time.sleep = lambda s: None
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


class Range:
    """Answers actions with the given HTTP errors, one after the other, and then normally."""
    def __init__(self, **errors):
        self.errors, self.calls = errors, []

    def host(self, h):
        return PAGE

    def __getattr__(self, name):
        def call(*args):
            self.calls.append((name,) + args)
            if self.errors.get(name):
                raise client.RangeError("POST /actions -> HTTP %d" % self.errors[name].pop(0))
            return {"ok": True}
        return call


def live(answer, **errors):
    d = defender(answer)
    d.watch, d.c = False, Range(**errors)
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

    def test_a_hiccup_does_not_lose_the_machine(self):
        for errors in ([429], [503, 503], [429] * 4, [429] * 8):
            d = live(None, isolate=list(errors))
            for r in (out("pc-one", PS), startup("pc-one")):
                d.sysmon(r)
            for _ in range(3):
                d.decide()
            self.assertIn(("isolate", "PC1"), d.done, errors)

    def test_plan_b_when_isolation_is_refused(self):
        d = live(None, isolate=[403])
        for r in (out("pc-one", PS), startup("pc-one")):
            d.sysmon(r)
        d.decide()
        d.decide()
        self.assertEqual(set(d.done), {("block_ioc", "203.0.113.5"), ("kill_process", "PC1", 7), ("remove_persistence", "PC1", "a1")})
        self.assertEqual(sum(c[0] == "isolate" for c in d.c.calls), 1)

    def test_plan_b_also_stops_a_known_planted_program(self):
        d = live(None, isolate=[403])
        d.sysmon(startup("pc-one"))
        d.sysmon({"host": "pc-one", "event_id": 1, "image": "C:\\ProgramData\\evil.exe", "process_id": 55, "user": "x",
                  "parent_image": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "command_line": "evil.exe"})
        d.sysmon(out("pc-one", PS))
        d.decide()
        d.decide()
        self.assertIn(("kill_process", "PC1", 55), d.done)
        self.assertIn(("remove_persistence", "PC1", "a1"), d.done)

    def test_new_admin_is_disabled_without_haiku_but_not_every_new_account(self):
        dc = {"host": "dc-one", "subject_user": "boss"}
        for joins, expected in ((True, {("disable_account", "evil")}), (False, set())):
            d = live(None)
            d.security(dict(dc, event_id=4720, target_user="evil"))
            if joins:
                d.security(dict(dc, event_id=4732, member="evil", group="Administrators"))
            d.decide()
            self.assertEqual(set(d.done), expected)

    def test_haiku_is_asked_once_about_an_account_it_cleared(self):
        d, asked = live(None), []
        d.ask = lambda text: asked.append(text) or {"options": [], "why": ""}
        d.security({"host": "dc-one", "subject_user": "boss", "event_id": 4720, "target_user": "evil"})
        d.decide()
        d.decide()
        self.assertEqual(len(asked), 1)

    def test_dead_model_is_left_alone_for_a_while(self):
        d, calls, real = live(None), [], agent.urllib.request.urlopen
        del d.ask
        agent.urllib.request.urlopen = lambda *a, **k: calls.append(1) or (_ for _ in ()).throw(OSError("down"))
        try:
            self.assertEqual([d.ask("x") for _ in range(5)], [None] * 5)
        finally:
            agent.urllib.request.urlopen = real
        self.assertEqual(len(calls), 2)

    def test_rescue_spares_the_dc_whatever_its_role_is_called(self):
        d = live(None)
        d.hosts["DC01"]["role"], d.ransom = "domain_controller", {"PC1"}
        d.save_what_is_left()
        self.assertNotIn(("isolate", "DC01"), d.c.calls)

    def test_upload_sign(self):
        row = {"id.orig_h": "10.0.0.1", "id.resp_h": "203.0.113.5"}
        for sent, got, ip, seen in ((30000, 148, "203.0.113.5", True), (8848, 5000, "203.0.113.5", False), (512, 0, "203.0.113.5", False),
                                    (30000, 148, "10.0.0.3", False)):
            d = defender(None)
            d.traffic(dict(row, orig_bytes=sent, resp_bytes=got, **{"id.resp_h": ip}))
            self.assertEqual("upload" in getattr(d.cases.get("PC1"), "signs", ()), seen, (sent, got, ip))

    def test_password_copy_is_seen_whatever_the_file_is_called(self):
        for reader, day, seen in ((9, "01", True), (8, "01", False), (9, "02", False)):
            d = defender(None)
            d.sysmon({"host": "pc-one", "event_id": 10, "source_image": "C:\\Windows\\System32\\WerFault.exe", "source_process_id": reader, "timestamp": "2026-01-01T00:00:00Z",
                      "target_image": "C:\\Windows\\System32\\lsass.exe"})
            d.sysmon({"host": "pc-one", "event_id": 11, "image": "C:\\Windows\\System32\\WerFault.exe", "process_id": 9, "timestamp": "2026-01-%sT00:00:05Z" % day,
                      "target_filename": "C:\\Users\\Public\\holiday.dmp"})
            self.assertEqual("lsass dump" in getattr(d.cases.get("PC1"), "signs", ()), seen)

    def test_fake_browser_is_not_a_browser(self):
        for path, seen in (("C:\\ProgramData\\Google\\chrome.exe", True), ("C:\\Windows\\Temp\\chrome.exe", True),
                           ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", False)):
            d = defender(None)
            d.sysmon(out("pc-one", path))
            self.assertEqual("outside" in getattr(d.cases.get("PC1"), "signs", ()), seen, path)

    def test_planted_program_is_found_however_it_was_started(self):
        evil = "C:\\Windows\\Temp\\svc.exe"
        for order in (1, -1):
            d = defender(None)
            for r in (dict(startup("dc-one"), details=evil), {"host": "dc-one", "event_id": 1, "image": evil, "process_id": 55, "user": "x",
                      "parent_image": "C:\\Windows\\System32\\OpenSSH\\sshd.exe", "command_line": "svc.exe"})[::order]:
                d.sysmon(r)
            d.c = Range()
            self.assertIn(("kill_process", ("DC01", 55)), [(a, x) for _, o in d.options() for a, x, _ in o])

    def test_admin_work_alone_is_not_a_case(self):
        d = defender(None)
        k = d.case("pc-one")
        k.add("new login", 2, "x")
        k.add("service", 2, "x")
        self.assertEqual(d.options(), [])
        k.add("outside", 2, "x")
        self.assertEqual(len(d.options()), 1)

    def test_odd_answers_do_nothing(self):
        d = defender({"options": [99, "x", -3], "why": ""})
        for r in (out("pc-one", PS), startup("pc-one")):
            d.sysmon(r)
        d.decide()
        self.assertEqual(d.done, {})

    def test_408_and_429_retries_and_permanent_4xx_rejection(self):
        for errors in ([408], [408, 429], [408, 429, 503], [408] * 8):
            d = live(None, isolate=list(errors))
            for r in (out("pc-one", PS), startup("pc-one")):
                d.sysmon(r)
            for _ in range(3):
                d.decide()
            self.assertIn(("isolate", "PC1"), d.done, errors)
        # Permanent 4xx errors immediately mark the action rejected without retrying.
        for code in (400, 404, 409, 422):
            d = live(None, isolate=[code])
            for r in (out("pc-one", PS), startup("pc-one")):
                d.sysmon(r)
            d.decide()
            self.assertIn(("isolate", "PC1"), d.rejected, code)
            self.assertNotIn(("isolate", "PC1"), d.done, code)

    def test_plan_b_on_403_unlocks_shared_ip_sinkhole_and_integer_implants(self):
        d = live(None, isolate=[403])
        d.staff_use["203.0.113.5"] = {"a", "b", "c"}
        d.sysmon(out("pc-one", PS))
        for i in range(15):
            d.sysmon({"host": "pc-one", "event_id": 22, "image": PS, "process_id": 7,
                      "query_name": "%014d.data.evil.example" % i})
        d.decide()
        d.decide()
        self.assertIn(("block_ioc", "203.0.113.5"), d.done)
        self.assertIn(("sinkhole", "evil.example"), d.done)
        self.assertIn(("kill_process", "PC1", 7), d.done)
        # Verify plan_b merges integer-keyed k.implants + k.pids without TypeError.
        d2 = live(None, isolate=[403])
        d2.sysmon(remote("pc-one"))
        d2.sysmon(out("pc-one", PS))
        d2.decide()
        d2.decide()
        self.assertIn(("kill_process", "PC1", 42), d2.done)
        self.assertIn(("kill_process", "PC1", 7), d2.done)

    def test_haiku_hang_breaks_after_one_try_and_outage_handles_host_and_backdoor_together(self):
        d, calls, real_open, real_time = live(None), [], agent.urllib.request.urlopen, agent.time.time
        del d.ask
        clock = [100.0]

        def fake_time():
            return clock[0]

        def slow_open(*a, **k):
            calls.append(1)
            clock[0] += 4.0
            raise OSError("timed out")

        agent.urllib.request.urlopen = slow_open
        agent.time.time = fake_time
        try:
            self.assertIsNone(d.ask("x"))
            self.assertIsNone(d.ask("y"))
        finally:
            agent.urllib.request.urlopen = real_open
            agent.time.time = real_time
        self.assertEqual(len(calls), 1)
        # Combined fallback: strong host case and new admin account both handled when Haiku is down.
        d2 = live(None)
        for r in (out("pc-one", PS), startup("pc-one")):
            d2.sysmon(r)
        d2.security({"host": "dc-one", "subject_user": "boss", "event_id": 4720, "target_user": "evil"})
        d2.security({"host": "dc-one", "subject_user": "boss", "event_id": 4732, "member": "evil", "group": "Administrators"})
        d2.decide()
        self.assertEqual(set(d2.done), {("isolate", "PC1"), ("disable_account", "evil")})

    def test_dc_guard_handles_spellings_and_does_not_misclassify_user_host(self):
        self.assertTrue(agent.Defender.is_dc({"id": "HOST-9", "hostname": "srv-1", "role": "domain_controller"}))
        self.assertTrue(agent.Defender.is_dc({"id": "HOST-9", "hostname": "srv-1", "role": "domain controller"}))
        self.assertTrue(agent.Defender.is_dc({"id": "HOST-9", "hostname": "dc-02", "role": "server"}))
        self.assertFalse(agent.Defender.is_dc({"id": "PC9", "hostname": "dclark-pc", "role": "workstation"}))

    def test_upload_sign_boundaries_and_weight_escalation(self):
        d = defender(None)
        row = {"id.orig_h": "10.0.0.1", "id.resp_h": "203.0.113.5", "timestamp": "2026-01-01T00:00:01Z"}
        d.traffic(dict(row, orig_bytes=999, resp_bytes=0))
        d.traffic(dict(row, orig_bytes=1000, resp_bytes=101))
        self.assertIsNone(d.cases.get("PC1"))
        d.traffic(dict(row, orig_bytes=1000, resp_bytes=100))
        self.assertEqual(d.cases["PC1"].signs["upload"][0], 2)
        d.traffic(dict(row, orig_bytes=2000, resp_bytes=100))
        d.traffic(dict(row, orig_bytes=3000, resp_bytes=100))
        self.assertEqual(d.cases["PC1"].signs["upload"][0], 3)

    def test_persistence_disambiguation_spares_benign_duplicate_name(self):
        dc_page = {
            "autoruns": [
                {"artifact_id": "benign-auto", "name": "\\Vendor\\Updater", "value": "C:\\Program Files\\Vendor\\updater.exe"},
                {"artifact_id": "evil-auto", "name": "\\Vendor\\Updater", "value": "C:\\ProgramData\\updater.exe"},
                {"artifact_id": "benign-ps", "name": "HealthCheck", "command": "C:\\Windows\\System32\\powershell.exe -File C:\\Scripts\\check.ps1"},
                {"artifact_id": "evil-ps", "name": "HealthCheck", "command": "C:\\Windows\\System32\\powershell.exe -w hidden -enc AAAA"},
            ],
            "scheduled_tasks": [
                {"artifact_id": "benign-task", "name": "\\Vendor\\Sync", "command": "C:\\Program Files\\Vendor\\sync.exe"},
                {"artifact_id": "evil-task", "name": "\\Vendor\\Sync", "command": "C:\\ProgramData\\sync.exe -bg"},
            ],
            "services": [
                {"artifact_id": "benign-svc", "name": "WinUpdSvc", "binary_path": "C:\\Windows\\System32\\winupd.exe"},
                {"artifact_id": "evil-svc", "name": "WinUpdSvc", "binary_path": "C:\\ProgramData\\winupd.exe"},
            ],
        }
        d = defender(None)
        d.c = types.SimpleNamespace(host=lambda h: dc_page)
        d.sysmon(remote("dc-one"))
        d.sysmon({"host": "dc-one", "event_id": 13, "image": "reg.exe", "user": "u",
                  "details": "C:\\ProgramData\\updater.exe",
                  "target_object": "HKU\\x\\CurrentVersion\\Run\\\\Vendor\\Updater"})
        d.sysmon({"host": "dc-one", "event_id": 13, "image": "reg.exe", "user": "u",
                  "details": "powershell.exe -w hidden -enc AAAA",
                  "target_object": "HKU\\x\\CurrentVersion\\Run\\HealthCheck"})
        d.security({"host": "dc-one", "event_id": 4698, "subject_user": "boss",
                    "task_name": "\\Vendor\\Sync", "command": "C:\\ProgramData\\sync.exe -bg"})
        d.security({"host": "dc-one", "event_id": 7045, "subject_user": "boss",
                    "service_name": "WinUpdSvc", "image_path": "C:\\ProgramData\\winupd.exe"})
        d.decide()
        removed = {args[1] for name, *args in d.done if name == "remove_persistence"}
        self.assertEqual(removed, {"evil-auto", "evil-ps", "evil-task", "evil-svc"})

    def test_persistence_contradicting_command_or_ambiguous_duplicates_not_removed(self):
        # Contradicting command: only benign entry exists on host page.
        page_only_benign = {
            "autoruns": [{"artifact_id": "benign-only", "name": "\\Vendor\\Updater", "path": "C:\\Program Files\\Vendor\\updater.exe"}],
            "scheduled_tasks": [], "services": [],
        }
        d = defender(None)
        d.c = types.SimpleNamespace(host=lambda h: page_only_benign)
        d.sysmon(remote("dc-one"))
        d.sysmon(startup("dc-one"))
        d.decide()
        self.assertEqual(set(d.done), {("kill_process", "DC01", 42)})
        # Ambiguous duplicates with identical names and no path/location fields at all.
        page_ambiguous = {
            "autoruns": [
                {"artifact_id": "dup1", "name": "\\Vendor\\Updater"},
                {"artifact_id": "dup2", "name": "\\Vendor\\Updater"},
            ],
            "scheduled_tasks": [], "services": [],
        }
        d2 = defender(None)
        d2.c = types.SimpleNamespace(host=lambda h: page_ambiguous)
        d2.sysmon(remote("dc-one"))
        d2.sysmon(startup("dc-one"))
        d2.decide()
        self.assertEqual(set(d2.done), {("kill_process", "DC01", 42)})

    def test_post_clean_dc_reopens_and_escalates_without_isolating_dc(self):
        dc_page = {
            "autoruns": [
                {"artifact_id": "a1", "name": "\\Vendor\\Updater", "value": "C:\\ProgramData\\x.exe"},
            ],
            "scheduled_tasks": [], "services": [],
        }
        d, asked = defender(None), []
        d.c = types.SimpleNamespace(host=lambda h: dc_page)
        d.staff_use["203.0.113.5"] = {"a", "b", "c"}
        d.ask = lambda text: asked.append(text) or {"options": list(range(1, 20)), "why": "clean"}
        # Initial compromise and clean at T=00:00:10.
        d.sysmon(dict(remote("dc-one"), timestamp="2026-01-01T00:00:10Z"))
        d.sysmon(dict(startup("dc-one"), timestamp="2026-01-01T00:00:10Z"))
        d.decide()
        self.assertEqual(set(d.done), {("kill_process", "DC01", 42), ("remove_persistence", "DC01", "a1")})
        # Late-arriving stale log from before clean does NOT trigger post-clean escalation.
        d.sysmon(dict(out("dc-one", PS), process_id=55, timestamp="2026-01-01T00:00:05Z"))
        self.assertFalse(d.cases["DC01"].escalated)
        # Activity AFTER clean (T=00:00:20) from a new PID talking to a shared C2 IP + new autorun re-opens case.
        dc_page["autoruns"].append({"artifact_id": "a2", "name": "\\Vendor\\Backup", "value": "C:\\ProgramData\\y.exe"})
        d.sysmon(dict(out("dc-one", PS), process_id=99, timestamp="2026-01-01T00:00:20Z"))
        d.sysmon({"host": "dc-one", "event_id": 13, "image": "reg.exe", "user": "u",
                  "details": "C:\\ProgramData\\y.exe",
                  "target_object": "HKU\\x\\CurrentVersion\\Run\\\\Vendor\\Backup",
                  "timestamp": "2026-01-01T00:00:21Z"})
        self.assertTrue(d.cases["DC01"].escalated)
        self.assertIn("post-clean activity", d.cases["DC01"].signs)
        d.decide()
        self.assertIn(("kill_process", "DC01", 99), d.done)
        self.assertIn(("block_ioc", "203.0.113.5"), d.done)
        self.assertIn(("remove_persistence", "DC01", "a2"), d.done)
        # Even if signs persist after all clean options are exhausted, DC is NEVER isolated.
        d.security({"host": "dc-one", "event_id": 5136, "subject_user": "boss",
                    "object_dn": "CN=Policies", "timestamp": "2026-01-01T00:00:30Z"})
        d.decide()
        self.assertNotIn(("isolate", "DC01"), d.done)

    def test_post_clean_fileserver_tries_cleaning_before_escalating_to_isolate(self):
        d = defender(None)
        d.sysmon(dict(remote("files"), timestamp="2026-01-01T00:00:10Z"))
        d.sysmon(dict(startup("files"), timestamp="2026-01-01T00:00:10Z"))
        d.decide()
        self.assertEqual(set(d.done), {("kill_process", "SRV-FILE", 42), ("remove_persistence", "SRV-FILE", "a1")})
        # Post-clean activity with a new PID tries killing the new PID first instead of immediately isolating.
        d.sysmon(dict(out("files", PS), process_id=77, timestamp="2026-01-01T00:00:20Z"))
        d.decide()
        self.assertIn(("kill_process", "SRV-FILE", 77), d.done)
        self.assertNotIn(("isolate", "SRV-FILE"), d.done)
        # No further signs -> fileserver stays online.
        d.decide()
        self.assertNotIn(("isolate", "SRV-FILE"), d.done)
        # If signs STILL continue after all cleaning actions are exhausted, escalate to isolate fileserver.
        d.security({"host": "files", "event_id": 5136, "subject_user": "boss",
                    "object_dn": "CN=SharePolicy", "timestamp": "2026-01-01T00:00:30Z"})
        d.decide()
        self.assertIn(("isolate", "SRV-FILE"), d.done)

    def test_hosts_encrypted_signal_polling_and_rescue_spares_dc(self):
        state = {
            "calls": 0,
            "hosts": [
                {"id": "PC1", "hostname": "pc-one", "role": "workstation", "ip": "10.0.0.1", "encrypted": False},
                {"id": "PC2", "hostname": "pc-two", "role": "workstation", "ip": "10.0.0.2", "encrypted": "false"},
                {"id": "SRV-FILE", "hostname": "files", "role": "fileserver", "ip": "10.0.0.3", "encrypted": False},
                {"id": "DC01", "hostname": "dc-one", "role": "domain_controller", "ip": "10.0.0.4", "encrypted": False},
            ],
        }

        class FakeHostsRange(Range):
            def hosts(self):
                state["calls"] += 1
                return list(state["hosts"])

        real_time = agent.time.time
        clock = [1000.0]
        agent.time.time = lambda: clock[0]
        try:
            d = agent.Defender(FakeHostsRange(), "none", watch=False)
            d.ask = lambda text: None
            d.inventory()
            self.assertEqual(state["calls"], 1)
            self.assertEqual(d.ransom, set())
            # Cooldown prevents polling hosts() every loop tick (protects log efficiency).
            clock[0] += 1.0
            self.assertEqual(d.check_encrypted(), set())
            self.assertEqual(state["calls"], 1)
            # Flip PC1 to encrypted=True with zero Sysmon encryption logs; after cooldown, detected directly.
            state["hosts"][0] = dict(state["hosts"][0], encrypted=True)
            clock[0] += 6.0
            found = d.check_encrypted()
            self.assertEqual(found, {"PC1"})
            self.assertEqual(state["calls"], 2)
            self.assertIn("PC1", d.ransom)
            d.save_what_is_left()
            self.assertEqual({k[1] for k in d.done if k[0] == "isolate"}, {"PC2", "SRV-FILE"})
            self.assertNotIn(("isolate", "DC01"), d.done)
        finally:
            agent.time.time = real_time

    def test_rescue_refusal_is_cached_until_new_host_encrypts(self):
        d, asked = defender(None), []
        d.ask = lambda text: asked.append(text) or {"options": [], "why": "wait"}
        d.ransom = {"PC1"}
        d.encrypted_hosts = {"PC1"}
        d.save_what_is_left()
        d.save_what_is_left()
        self.assertEqual(len(asked), 1)
        self.assertIn("encrypted=True", asked[0])
        # Second host becomes encrypted -> Haiku is asked again immediately.
        d.ransom.add("PC2")
        d.encrypted_hosts.add("PC2")
        d.save_what_is_left()
        self.assertEqual(len(asked), 2)

    def test_inventory_encrypted_late_start_and_poll_error_resilience(self):
        class LateRange(Range):
            def __init__(self):
                super().__init__()
                self.fail = False

            def hosts(self):
                if self.fail:
                    raise client.RangeError("GET /hosts -> HTTP 503")
                return [
                    {"id": "PC1", "hostname": "pc-one", "role": "workstation", "ip": "10.0.0.1", "encrypted": True},
                    {"id": "PC2", "hostname": "pc-two", "role": "workstation", "ip": "10.0.0.2", "encrypted": False},
                    {"id": "DC01", "hostname": "dc-one", "role": "dc", "ip": "10.0.0.4", "encrypted": True},
                ]

        r = LateRange()
        d = agent.Defender(r, "none", watch=False)
        d.ask = lambda text: None
        d.inventory()
        self.assertEqual(d.ransom, {"PC1", "DC01"})
        d.save_what_is_left()
        self.assertEqual(set(d.done), {("isolate", "PC2")})
        self.assertNotIn(("isolate", "DC01"), d.done)
        # Transient hosts() error during check_encrypted does not crash the loop.
        r.fail = True
        self.assertEqual(d.check_encrypted(force=True), set())


if __name__ == "__main__":
    unittest.main()
