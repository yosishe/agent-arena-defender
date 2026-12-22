"""Score a defender on fixed scenarios, so two versions can be compared fairly.

    python -m shared.eval.run_eval                 # rules brain, free
    python -m shared.eval.run_eval --brain haiku   # costs tokens: needs ANTHROPIC_API_KEY
    python -m shared.eval.run_eval --brain none    # no defender: the attacker should win

Same seeds every time, so a change in the table comes from your change, not from luck.
Every scenario is our guess at the arena, not organizer material.
"""
import argparse
import os
import statistics

from shared.arena.sim import ATTACKERS, WORKSTATIONS, Simulation
from shared.defender.adapter import PracticeAdapter
from shared.defender.agent import Defender

SEEDS = [0, 1, 2, 3, 4, 5, 6, 7]
OFFICES = [
    ("quiet office", dict(noise=1.0, busy=False)),
    ("busy office", dict(noise=3.0, busy=True)),   # normal activity that looks like an attack
]
SCENARIOS = [(f"{attacker} / {office}", dict(attacker=attacker, **kw))
             for attacker in ATTACKERS for office, kw in OFFICES]


def blind_isolate_all(sim):
    """A bad defender that reads nothing and cuts off every workstation at tick 3.
    The arena must score it below the rules, or it teaches the wrong habit."""
    if sim.tick == 3:
        for host in WORKSTATIONS:
            sim.take_action("isolate_host", host)


def evaluate(brain="rules", prompt="v2", seeds=SEEDS, attackers=ATTACKERS, delay=2):
    rows, total_cost = [], 0.0
    for name, kw in SCENARIOS:
        if kw["attacker"] not in attackers:
            continue
        results = []
        for seed in seeds:
            sim = Simulation(seed=seed, delay=delay, **kw)
            if brain == "none":
                defender = None
            elif brain == "blind":
                defender = blind_isolate_all
            else:
                defender = Defender(PracticeAdapter(sim), brain=brain, prompt_version=prompt)
            results.append(sim.run(defender))
            if defender is not None and brain == "haiku":
                total_cost += defender.cost_usd()
        rows.append({
            "scenario": name,
            "stopped": sum(r.stopped for r in results),
            "runs": len(results),
            "score": statistics.mean(r.score for r in results),
            "score_no_penalty": statistics.mean(r.score_no_penalty for r in results),
            "false_positives": sum(r.false_positives for r in results),
            "downtime": statistics.mean(r.downtime for r in results),
            "avg_ticks": statistics.mean(r.ticks for r in results),
        })
    return rows, total_cost


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--brain", choices=["none", "blind", "rules", "haiku"], default="rules")
    p.add_argument("--delay", type=int, default=2, help="ticks between asking for an action and its effect")
    p.add_argument("--prompt", default="v2")
    p.add_argument("--seeds", type=int, default=len(SEEDS), help="fewer seeds = cheaper haiku runs")
    p.add_argument("--attacker", choices=ATTACKERS, action="append", help="limit to these attackers")
    args = p.parse_args()
    if args.brain == "haiku" and not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Set ANTHROPIC_API_KEY in your shell first.")
    rows, cost = evaluate(args.brain, args.prompt, SEEDS[:args.seeds], args.attacker or ATTACKERS, args.delay)
    print(f"brain={args.brain} prompt={args.prompt} delay={args.delay}")
    print(f"{'scenario':<28}{'stopped':>9}{'score':>8}{'no-penalty':>12}{'wrong':>7}{'downtime':>10}{'ticks':>7}")
    for r in rows:
        print(f"{r['scenario']:<28}{r['stopped']:>4}/{r['runs']:<4}{r['score']:>8.1f}"
              f"{r['score_no_penalty']:>12.1f}{r['false_positives']:>7}{r['downtime']:>10.1f}{r['avg_ticks']:>7.1f}")
    print(f"overall: score {statistics.mean(r['score'] for r in rows):.1f}, "
          f"no-penalty {statistics.mean(r['score_no_penalty'] for r in rows):.1f}")
    print("score = our guess: 100 for containing in the first stage, 20 less per later stage, minus 10 per "
          "wrong action and 0.25 per tick of innocent downtime. no-penalty = same without the minuses.")
    if args.brain == "haiku":
        print(f"estimated cost of this eval: ${cost:.4f}")


if __name__ == "__main__":
    main()
