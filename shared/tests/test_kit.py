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
