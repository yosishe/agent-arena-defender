"""Score a defender on fixed scenarios, so two versions can be compared fairly.

    python -m shared.eval.run_eval                 # rules brain, free
    python -m shared.eval.run_eval --brain haiku   # costs tokens: needs ANTHROPIC_API_KEY
    python -m shared.eval.run_eval --brain none    # no defender: the attacker should win

Same seeds every time, so a change in the table comes from your change, not from luck.
"""
import argparse
import os
import statistics

from shared.arena.sim import Simulation
from shared.defender.adapter import PracticeAdapter
from shared.defender.agent import Defender

SEEDS = [0, 1, 2, 3, 4, 5, 6, 7]
SCENARIOS = [
    ("basic", dict(adaptive=False, noise=1.0)),
    ("adaptive attacker", dict(adaptive=True, noise=1.0)),
    ("noisy office", dict(adaptive=False, noise=3.0)),
    ("adaptive + noisy", dict(adaptive=True, noise=3.0)),
]


def evaluate(brain="rules", prompt="v1", seeds=SEEDS):
    rows, total_cost = [], 0.0
    for name, kw in SCENARIOS:
        results = []
        for seed in seeds:
            sim = Simulation(seed=seed, **kw)
            defender = None if brain == "none" else Defender(PracticeAdapter(sim), brain=brain, prompt_version=prompt)
            results.append(sim.run(defender))
            if defender is not None and brain == "haiku":
                total_cost += defender.cost_usd()
        rows.append({
            "scenario": name,
            "stopped": sum(r.stopped for r in results),
            "runs": len(results),
            "avg_score": statistics.mean(r.score for r in results),
            "false_positives": sum(r.false_positives for r in results),
            "avg_ticks": statistics.mean(r.ticks for r in results),
        })
    return rows, total_cost


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--brain", choices=["none", "rules", "haiku"], default="rules")
    p.add_argument("--prompt", default="v1")
    p.add_argument("--seeds", type=int, default=len(SEEDS), help="fewer seeds = cheaper haiku runs")
    args = p.parse_args()
    if args.brain == "haiku" and not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Set ANTHROPIC_API_KEY in your shell first.")
    rows, cost = evaluate(args.brain, args.prompt, SEEDS[:args.seeds])
    print(f"brain={args.brain} prompt={args.prompt}")
    print(f"{'scenario':<20}{'stopped':>10}{'avg score':>12}{'false pos':>11}{'avg ticks':>11}")
    for r in rows:
        print(f"{r['scenario']:<20}{r['stopped']:>5}/{r['runs']:<4}{r['avg_score']:>12.1f}"
              f"{r['false_positives']:>11}{r['avg_ticks']:>11.1f}")
    print(f"overall avg score: {statistics.mean(r['avg_score'] for r in rows):.1f}")
    if args.brain == "haiku":
        print(f"estimated cost of this eval: ${cost:.4f}")


if __name__ == "__main__":
    main()
