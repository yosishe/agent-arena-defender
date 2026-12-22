import unittest

from shared.arena.sim import Simulation
from shared.defender.adapter import PracticeAdapter
from shared.defender.agent import Defender
from shared.defender import rules


class KitTests(unittest.TestCase):
    def test_attacker_wins_with_no_defender(self):
        result = Simulation(seed=1).run(None)
        self.assertFalse(result.stopped)
        self.assertEqual(result.stage_reached, "exfiltration")

    def test_rules_defender_stops_basic_attack_early(self):
        sim = Simulation(seed=1)
        result = sim.run(Defender(PracticeAdapter(sim), brain="rules"))
        self.assertTrue(result.stopped)
        self.assertEqual(result.false_positives, 0)

    def test_blocking_an_office_ip_counts_as_false_positive(self):
        sim = Simulation(seed=1)
        sim.step_once()
        sim.take_action("block_ip", "10.0.0.11")
        self.assertEqual(sim.false_positives, 1)

    def test_detectors_ignore_normal_office_traffic(self):
        sim = Simulation(seed=2)
        for _ in range(5):
            sim._benign()
        self.assertEqual(rules.detect(sim.events), [])

    def test_same_seed_gives_same_run(self):
        a = Simulation(seed=4, adaptive=True).run(None)
        b = Simulation(seed=4, adaptive=True).run(None)
        self.assertEqual((a.ticks, a.stage_reached), (b.ticks, b.stage_reached))


if __name__ == "__main__":
    unittest.main()


class FakeBlock:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeClient:
    """Stands in for anthropic.Anthropic so the haiku path runs without a key or cost."""
    def __init__(self):
        self.messages = self
        self.calls = []

    def create(self, **kw):
        self.calls.append(kw)
        text = kw["messages"][0]["content"]
        blocks = []
        for line in text.splitlines():
            if line.startswith("- ") and "->" in line:
                action, target = line.split("->")[1].split()
                blocks.append(FakeBlock(type="tool_use", name="take_action",
                                        input={"action": action, "target": target, "reason": "test"}))
        return FakeBlock(content=blocks[:1], stop_reason="tool_use",
                         usage=FakeBlock(input_tokens=500, output_tokens=50))


class HaikuPathTests(unittest.TestCase):
    def test_haiku_brain_sends_model_and_tool_and_acts(self):
        sim = Simulation(seed=1)
        d = Defender(PracticeAdapter(sim), brain="haiku")
        d._client = FakeClient()
        result = sim.run(d)
        call = d._client.calls[0]
        self.assertEqual(call["model"], "claude-haiku-5-5")
        self.assertEqual(call["tools"][0]["name"], "take_action")
        self.assertTrue(result.stopped)
        self.assertGreater(d.cost_usd(), 0)


class BrokenClient:
    def __init__(self):
        self.messages = self

    def create(self, **kw):
        raise ConnectionError("no network")


class FallbackTests(unittest.TestCase):
    def test_model_error_falls_back_to_rules(self):
        sim = Simulation(seed=1)
        d = Defender(PracticeAdapter(sim), brain="haiku")
        d._client = BrokenClient()
        self.assertTrue(sim.run(d).stopped)


class HarderArenaTests(unittest.TestCase):
    def test_every_attacker_wins_with_no_defender(self):
        from shared.arena.sim import ATTACKERS
        for attacker in ATTACKERS:
            self.assertFalse(Simulation(seed=2, attacker=attacker).run(None).stopped, attacker)

    def test_slow_attacker_stays_under_scan_threshold_in_one_window(self):
        sim = Simulation(seed=1, attacker="slow")
        for _ in range(6):
            sim.step_once()
        scans = [e for e in sim.events if e["kind"] == "conn" and e["src_ip"] == sim.attacker_ip]
        self.assertLess(len({e["port"] for e in scans}), rules.SCAN_PORT_THRESHOLD)

    def test_busy_office_makes_suspicious_looking_normal_events(self):
        sim = Simulation(seed=0, busy=True)
        for _ in range(30):
            sim._benign(); sim._busy_office(); sim.tick += 1
        self.assertTrue(rules.detect(sim.events))   # rules fire on activity that is not an attack

    def test_blocking_the_backup_server_is_a_wrong_action(self):
        from shared.arena.sim import BACKUP_IP
        sim = Simulation(seed=1, busy=True)
        sim.step_once()
        sim.take_action("block_ip", BACKUP_IP)
        self.assertEqual(sim.false_positives, 1)

    def test_scores_with_and_without_penalty(self):
        from shared.arena.sim import Result
        r = Result(stopped=True, stage_reached="initial_access", stage_index=1, ticks=5, false_positives=2)
        self.assertEqual(r.score_no_penalty, 80)
        self.assertEqual(r.score, 60)


class ConnectKitTests(unittest.TestCase):
    def test_answer_key_adapter_keeps_the_contract_against_the_invented_api(self):
        from shared.connect.practice import server as practice
        from shared.connect.practice.solution_adapter import RangeAdapter
        from shared.connect.smoke_test import check
        srv, rng = practice.serve(port=0, attacker="slow", busy=True, seed=1, tick_seconds=0.05)
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            adapter = RangeAdapter(url, practice.TOKEN)
            problems, counts = check(adapter, wait=0.4, try_action=("block_ip", "203.0.113.250"))
            self.assertEqual(problems, [])
            self.assertIn("auth", counts)
        finally:
            srv.shutdown()

    def test_invented_api_rejects_a_missing_token(self):
        import urllib.error
        import urllib.request
        from shared.connect.practice import server as practice
        srv, _ = practice.serve(port=0, tick_seconds=0.05)
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/v2/clock")
            self.assertEqual(ctx.exception.code, 401)
        finally:
            srv.shutdown()

class RecordingClient:
    """Fake model that never acts, and records what it was shown."""
    def __init__(self, stop_reason="end_turn"):
        self.messages = self
        self.prompts = []
        self.stop_reason = stop_reason

    def create(self, **kw):
        self.prompts.append(kw["messages"][0]["content"])
        return FakeBlock(content=[], stop_reason=self.stop_reason,
                         usage=FakeBlock(input_tokens=1000, output_tokens=100))


class BlindSpotTests(unittest.TestCase):
    def test_model_looks_at_quiet_attacker_before_any_detector_fires(self):
        sim = Simulation(seed=1, attacker="slow")
        d = Defender(PracticeAdapter(sim), brain="haiku")
        d._client = RecordingClient()
        for _ in range(16):
            sim.step_once()
            d(sim)
        self.assertTrue(d._client.prompts, "the model was never asked")
        first = d._client.prompts[0]
        self.assertIn("Detector findings (signal -> suggested action):\nnone", first)
        self.assertIn("failed logins from outside", " ".join(d._client.prompts))

    def test_periodic_look_is_rate_limited(self):
        sim = Simulation(seed=1, attacker="slow")
        d = Defender(PracticeAdapter(sim), brain="haiku")
        d._client = RecordingClient()
        for _ in range(20):
            sim.step_once()
            d(sim)
        self.assertLessEqual(len(d._client.prompts), 20 // 5 + 1)

    def test_refusal_falls_back_to_rules(self):
        sim = Simulation(seed=1)
        d = Defender(PracticeAdapter(sim), brain="haiku")
        d._client = RecordingClient(stop_reason="refusal")
        self.assertTrue(sim.run(d).stopped)


class DebriefTests(unittest.TestCase):
    def _record(self, **sim_kw):
        sim = Simulation(seed=3, **sim_kw)
        d = Defender(PracticeAdapter(sim), brain="rules")
        r = sim.run(d)
        return {"result": {**r.__dict__, "score": r.score, "score_no_penalty": r.score_no_penalty},
                "truth": sim.truth(), "decisions": d.decisions}

    def test_debrief_names_wrong_actions_in_a_busy_office(self):
        from shared.debrief.debrief import debrief
        text = debrief(self._record(attacker="adaptive", busy=True, noise=3.0))
        self.assertIn("שגוי", text)
        self.assertIn("מה כדאי לשנות", text)

    def test_debrief_works_without_ground_truth(self):
        from shared.debrief.debrief import debrief
        record = self._record()
        record["truth"] = None
        self.assertIn("בזירה האמיתית אין לנו את האמת", debrief(record))

class RealismTests(unittest.TestCase):
    def test_action_waits_for_the_delay(self):
        sim = Simulation(seed=1, delay=2)
        sim.step_once()
        r = sim.take_action("block_ip", sim.attacker_ip)
        self.assertEqual(r["status"], "pending")
        sim.step_once()
        self.assertNotIn(sim.attacker_ip, sim.blocked_ips)
        sim.step_once()
        self.assertIn(sim.attacker_ip, sim.blocked_ips)

    def test_cutting_off_every_workstation_scores_below_the_rules(self):
        from shared.eval.run_eval import blind_isolate_all
        blind, rules_ = [], []
        for seed in range(4):
            blind.append(Simulation(seed=seed, attacker="adaptive", busy=True, noise=3.0, delay=2).run(blind_isolate_all).score)
            sim = Simulation(seed=seed, attacker="adaptive", busy=True, noise=3.0, delay=2)
            rules_.append(sim.run(Defender(PracticeAdapter(sim), brain="rules")).score)
        self.assertLess(sum(blind), sum(rules_))

    def _inside(self):
        sim = Simulation(seed=1)
        while sim.stage_index < 2:
            sim.step_once()
        return sim

    def test_isolating_the_host_alone_does_not_end_the_game(self):
        sim = self._inside()
        first = sim.foothold
        sim.take_action("isolate_host", first)
        self.assertFalse(sim.stopped)
        self.assertNotEqual(sim.foothold, first)      # logged in again with the stolen password

    def test_isolating_after_locking_the_stolen_account_contains_it(self):
        sim = self._inside()
        sim.take_action("disable_account", sim.victim_user)
        self.assertFalse(sim.stopped)                 # its open session still works
        sim.take_action("isolate_host", sim.foothold)
        self.assertTrue(sim.stopped)


class RobustnessTests(unittest.TestCase):
    def test_cut_off_answer_falls_back_to_rules(self):
        sim = Simulation(seed=1)
        d = Defender(PracticeAdapter(sim), brain="haiku")
        d._client = RecordingClient(stop_reason="max_tokens")
        self.assertTrue(sim.run(d).stopped)

    def test_failed_action_is_retried_then_given_up(self):
        class Flaky(PracticeAdapter):
            calls = 0
            def do_action(self, action, target):
                Flaky.calls += 1
                if Flaky.calls == 1:
                    return {"ok": False, "error": "busy"}
                return super().do_action(action, target)
        sim = Simulation(seed=1)
        d = Defender(Flaky(sim), brain="rules")
        result = sim.run(d)
        self.assertTrue(result.stopped)
        self.assertGreaterEqual(Flaky.calls, 2)

        class Broken(PracticeAdapter):
            calls = 0
            def do_action(self, action, target):
                Broken.calls += 1
                raise ConnectionError("arena down")
        sim = Simulation(seed=1)
        d = Defender(Broken(sim), brain="rules")
        for _ in range(8):
            sim.step_once()
            d(sim)
        from shared.defender.agent import MAX_TRIES_PER_ACTION
        per_action = max(d.tries.values())
        self.assertEqual(per_action, MAX_TRIES_PER_ACTION)

    def test_model_client_has_a_timeout(self):
        try:
            import anthropic
        except ImportError:
            self.skipTest("anthropic is not installed")
        seen = {}
        real = anthropic.Anthropic
        anthropic.Anthropic = lambda **kw: seen.update(kw) or object()
        try:
            Defender(PracticeAdapter(Simulation(seed=1)), brain="haiku")._client_or_none()
        finally:
            anthropic.Anthropic = real
        self.assertIn("timeout", seen)
