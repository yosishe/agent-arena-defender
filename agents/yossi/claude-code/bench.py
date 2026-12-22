"""The fixed benchmark: same games every time, so a change in the score comes from the change in the agent.

    python3 agents/yossi/claude-code/bench.py                 # tuning games
    python3 agents/yossi/claude-code/bench.py --check         # same arenas, seeds nobody tuned on
    python3 agents/yossi/claude-code/bench.py --heldout       # arenas nobody tuned on. Look rarely!

No model is called. "code only" is the honest number. Rows with a stand-in show what the
structure is worth IF Haiku judges that well: the stand-in knows the truth and errs at the given rate.
"""
import argparse
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2])]

import arenas
import challenge as ch
from defender import Defender
from haiku import StandInJudge
from shared.arena.sim import ACTIONS
from shared.defender.agent import Defender as Baseline

TUNE, CHECK = range(0, 40), range(5000, 5040)
KINDS = arenas.KINDS


class GameAdapter:
    """Connects a defender to a practice game under the rules of one challenge."""

    def __init__(self, sim, challenge):
        self.sim, self.c = sim, challenge
        self.wrong = []                      # action names of the wrong actions, so each kind can have its own price
        original = sim._apply

        def apply(action, target):
            before = sim.false_positives
            original(action, target)
            if sim.false_positives > before:
                self.wrong.append(action)
        sim._apply = apply

    def now(self):
        return self.sim.tick

    def list_actions(self):
        return [a for a in ACTIONS if self.c["actions"][a]["allowed"]]

    def fetch_logs(self, since):
        return [e for e in self.sim.query_logs(since=since, limit=10_000) if e["kind"] in self.c["log_kinds"]]

    def do_action(self, action, target):
        if not self.c["actions"][action]["allowed"]:
            return {"ok": False, "error": "not allowed in this challenge"}
        self.sim.delay = self.c["actions"][action]["delay_ticks"]
        return self.sim.take_action(action, target)


def play(sim, make_defender, challenge):
    adapter = GameAdapter(sim, challenge)
    result = sim.run(make_defender(adapter, sim))
    if getattr(sim, "quiet", False):         # nobody attacked: full points, minus what we broke
        result.stopped, result.stage_index = True, 0
    return {"score": ch.score(result, adapter.wrong, challenge), "stopped": result.stopped,
            "stage": result.stage_index, "wrong": len(adapter.wrong), "acts": len(result.actions)}


def ours(settings, challenge, rates=None, model_ticks=None):
    """rates=None: code only. Otherwise a stand-in judge with these two error rates."""
    def make(adapter, sim):
        judge = None
        if rates is not None:
            judge = StandInJudge(sim, rates, model_ticks or ch.model_ticks(challenge))
        return Defender(adapter, settings, judge)
    return make


def baseline(adapter, sim):
    return Baseline(adapter, brain="rules")


def run(make_defender, challenge, kinds=KINDS, seeds=TUNE):
    """{arena kind: [(attacker, game summary)]}"""
    return {k: [(a, play(sim, make_defender, challenge)) for a, sim in arenas.games(k, seeds)] for k in kinds}


def mean(rows, field):
    return statistics.mean(g[field] for _, g in rows)


def overall(results, challenge):
    return statistics.mean(ch.average(rows, challenge) for rows in results.values())


def print_table(rows_by_name, challenge):
    kinds = list(next(iter(rows_by_name.values())))
    print(f"{'':<34}{'score':>7}{'stopped':>9}{'wrong/game':>12}  " + "".join(f"{k:>10}" for k in kinds))
    for name, results in rows_by_name.items():
        every = [r for rows in results.values() for r in rows]
        print(f"{name:<34}{overall(results, challenge):>7.1f}{100 * mean(every, 'stopped'):>8.0f}%{mean(every, 'wrong'):>12.2f}  "
              + "".join(f"{ch.average(results[k], challenge):>10.1f}" for k in kinds))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", action="store_true")
    p.add_argument("--heldout", action="store_true")
    p.add_argument("--challenge", default="default", help="a folder name under challenges/")
    args = p.parse_args()
    challenge = ch.load(args.challenge)
    settings = ch.load_settings(args.challenge)
    if args.heldout:
        from heldout.arenas import HOLDOUT
        seeds = range(100)

        def go(make):
            return {k: [(k, play(f(s), make, challenge)) for s in seeds] for k, f in HOLDOUT.items()}
    else:
        def go(make):
            return run(make, challenge, seeds=CHECK if args.check else TUNE)
    print(f"challenge={args.challenge}, a model answer takes {ch.model_ticks(challenge)} ticks")
    print_table({
        "baseline: shared rules": go(baseline),
        "ours, code only": go(ours(settings, challenge)),
        "ours + stand-in, 10% wrong": go(ours(settings, challenge, (0.1, 0.1))),
        "ours + stand-in, 30% wrong": go(ours(settings, challenge, (0.3, 0.3))),
        "ours + stand-in, coin flip": go(ours(settings, challenge, (0.5, 0.5))),
        "ours + stand-in, 10%, 10 ticks": go(ours(settings, challenge, (0.1, 0.1), 10)),
    }, challenge)


if __name__ == "__main__":
    main()
