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
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2])]

import arenas
import challenge as ch
from defender import Defender
from haiku import StandInJudge
from shared.arena.sim import ACTIONS
from shared.defender.agent import Defender as Baseline

TUNE, CHECK = range(0, 24), range(5000, 5024)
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


def play(make, make_defender, challenge, recorded=True):
    sim = make()
    adapter = GameAdapter(sim, challenge)
    log = [e for e in arenas.recording(make) if e["kind"] in challenge["log_kinds"]] if recorded else []
    result = sim.run(make_defender(adapter, sim, log))
    if getattr(sim, "quiet", False):         # nobody attacked: full points, minus what we broke
        result.stopped, result.stage_index = True, 0
    return {"score": ch.score(result, adapter.wrong, challenge), "stopped": result.stopped,
            "stage": result.stage_index, "wrong": len(adapter.wrong), "acts": len(result.actions)}


def ours(settings, challenge, rates=None, model_ticks=None):
    """rates=None: code only, also where only Haiku may act. Otherwise a stand-in judge with these error rates."""
    if rates is None:
        settings = ch.code_alone(settings)

    def make(adapter, sim, recording):
        judge = None
        if rates is not None:
            judge = StandInJudge(sim, rates, model_ticks or ch.model_ticks(challenge))
        return Defender(adapter, settings, judge, recording=recording)
    return make


def baseline(adapter, sim, recording):
    return Baseline(adapter, brain="rules")


def run(make_defender, challenge, kinds=KINDS, seeds=TUNE, recorded=None):
    """{arena kind: [(attacker, game summary)]}. recorded: did we record an ordinary day first?"""
    if recorded is None:
        recorded = challenge["can_record_ordinary_work"]
    return {k: [(a, play(make, make_defender, challenge, recorded)) for a, make in arenas.games(k, seeds)] for k in kinds}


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


ROWS = {                                     # name: (the stand-in's error rates, its delay, was an ordinary day recorded)
    "baseline: shared rules": None,
    "ours, code only": (None, None, True),
    "ours, code only, no recording": (None, None, False),
    "ours + stand-in, errs 2% / 20%": ((0.02, 0.2), None, True),
    "ours + stand-in, errs 10% / 20%": ((0.1, 0.2), None, True),
    "ours + stand-in, coin flip": ((0.5, 0.5), None, True),
}


def _part(job):
    name, kind, challenge_name, group = job
    challenge, settings = ch.load(challenge_name), ch.load_settings(challenge_name)
    if ROWS[name] is None:
        make, recorded = baseline, False
    else:
        rates, ticks, recorded = ROWS[name]
        make = ours(settings, challenge, rates, ticks)
    if group == "heldout":
        from heldout.arenas import HOLDOUT2 as HOLDOUT
        games = [(kind, lambda quiet=False, s=s: HOLDOUT[kind](s, quiet=quiet)) for s in range(100)]
        return [(a, play(m, make, challenge, recorded)) for a, m in games]
    return run(make, challenge, [kind], CHECK if group == "check" else TUNE, recorded)[kind]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", action="store_true")
    p.add_argument("--heldout", action="store_true")
    p.add_argument("--challenge", default="default", help="a folder name under challenges/")
    args = p.parse_args()
    group = "heldout" if args.heldout else "check" if args.check else "tune"
    kinds = KINDS
    if args.heldout:
        from heldout.arenas import HOLDOUT2 as HOLDOUT
        kinds = list(HOLDOUT)
    challenge = ch.load(args.challenge)
    print(f"challenge={args.challenge}, games={group}, {challenge['who_may_act']}, a model answer takes {ch.model_ticks(challenge)} ticks. "
          "Errs 2% / 20% = acts on 2% of the innocent cases, misses 20% of the attacks")
    jobs = [(name, kind, args.challenge, group) for name in ROWS for kind in kinds]
    with Pool() as pool:
        parts = dict(zip(jobs, pool.map(_part, jobs)))
    print_table({name: {k: parts[(name, k, args.challenge, group)] for k in kinds} for name in ROWS}, challenge)


if __name__ == "__main__":
    main()
