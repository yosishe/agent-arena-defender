"""Two checks behind section 6 of research/challenge.md. Free, no API key.

What happens when decisions arrive late, and what a defender that reads no logs
scores. Uses the arena's own delay, downtime cost and footholds.

    python3 research/challenge_check.py
"""
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.arena import sim as arena
from shared.defender.adapter import PracticeAdapter
from shared.defender.agent import Defender

SEEDS = range(200)
CASES = [("standard", False), ("fast", False), ("slow", True), ("adaptive", True)]


def rules(sim):
    return Defender(PracticeAdapter(sim), brain="rules")


def blind(at_tick):
    """Reads nothing. Isolates all three workstations once."""
    def make(sim):
        done = []

        def tick(_):
            if sim.tick >= at_tick and not done:
                done.append(True)
                for host in arena.HOSTS[:3]:
                    sim.take_action("isolate_host", host)
        return tick
    return make


def main():
    defenders = [(f"rules, delay {d}", rules, d) for d in (0, 2, 4)]
    defenders += [(f"blind isolate, tick {t}", blind(t), 2) for t in (3, 9)]
    print(f"{'score / stopped':<24}" + "".join(f"{a + (' busy' if b else ' quiet'):>18}" for a, b in CASES))
    for name, make, delay in defenders:
        cells = []
        for attacker, busy in CASES:
            results = []
            for seed in SEEDS:
                sim = arena.Simulation(seed=seed, attacker=attacker, busy=busy, noise=3.0 if busy else 1.0,
                                       delay=delay)
                results.append(sim.run(make(sim)))
            score = statistics.mean(r.score for r in results)
            stopped = statistics.mean(r.stopped for r in results)
            cells.append(f"{score:.0f} / {stopped:.0%}")
        print(f"{name:<24}" + "".join(f"{c:>18}" for c in cells))


if __name__ == "__main__":
    main()
