"""A dress rehearsal: whole games on a network the agent was not built for, in rehearsal/ and rehearsal2/ (see BRIEF.md in each).

    python3 agents/yossi/claude-code/rehearse.py --agent old --games 12          games against a fresh attacker
    python3 agents/yossi/claude-code/rehearse.py --agent story --rounds 6        one attacker that learns from game to game

The game stands still while Haiku answers, and the answer lands as many ticks later as it really took
(or --answer-ticks). Haiku runs through the Claude Code account, without an API key.
"""
import argparse
import json
import math
import statistics
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from multiprocessing import get_context
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(HERE)]
import haiku
from connectors import ARENAS, OldAgent, load_arena
from story import Learned, StoryAgent


class Later:
    """The real model in a game that stands still while it answers. The answer lands in the game after the time it took."""

    def __init__(self, client, ticks, effort="low"):
        self.client, self.ticks, self.effort, self.waiting, self.calls = client, ticks, effort, [], []
        self.pool = ThreadPoolExecutor(8)

    def send(self, now, key, system, text, tool, read):
        self.waiting.append((now, key, self.pool.submit(self._call, now, system, text, tool, read)))

    def _call(self, now, system, text, tool, read):
        start, call = time.monotonic(), {"tick": now, "text": text, "answer": None}
        try:
            r = self.client.messages.create(model=haiku.MODEL, max_tokens=3000, output_config={"effort": self.effort}, system=system,
                                            tools=[tool], tool_choice={"type": "auto"}, messages=[{"role": "user", "content": text}])
            found = [b.input for b in r.content if b.type == "tool_use"]
            call.update(answer=read(found[0]) if found else None, tokens=(r.usage.input_tokens, r.usage.output_tokens))
        except Exception as err:
            call["error"] = repr(err)[:200]
        call["seconds"] = round(time.monotonic() - start, 2)
        self.calls.append(call)
        return call["answer"], self.ticks or max(1, math.ceil(call["seconds"] / 2))      # one tick is two seconds

    def collect(self, now):
        ready = [(key, f.result()[0]) for sent, key, f in self.waiting if sent < now and sent + f.result()[1] <= now]
        self.waiting = [w for w in self.waiting if not (w[0] < now and w[0] + w[2].result()[1] <= now)]
        return ready


# ---------- games ----------
def ordinary_day(Game, World, seed, org):
    a = Game(World, seed, org, attack=False)
    day = [a.pull()]
    while a.running():
        day.append(a.step())
    return day


def play(Game, World, make, seed, org, days, client, args, memory=None, attack=True):
    a = Game(World, seed, org, memory, attack)
    later = Later(client, args.answer_ticks, args.effort) if client else None
    agent = make(a, days[org], later, dict(json_option(x) for x in args.set))
    batch = a.pull()
    while a.running():
        agent.turn(batch)
        batch = a.step()
    s = a.w.score()
    print(f"  org {org} seed {seed}: {a.w.status()['state']} {s['total']:.0f}, {a.tick} ticks, {len(later.calls) if later else 0} calls", file=sys.stderr, flush=True)
    return {"seed": seed, "org": org, "attack": attack, "outcome": a.w.status()["state"], "score": s["total"], "breakdown": s.get("breakdown", s), "ticks": a.tick,
            "acts": a.acts, "orders": a.orders, "calls": later.calls if later else [], "truth": a.w.truth(), "notes": getattr(agent, "notes", [])}


def json_option(x):
    k, v = x.split("=", 1)
    return k, json.loads(v)


def summary(name, rows):
    scores = [r["score"] for r in rows]
    spread = 2 * statistics.stdev(scores) / math.sqrt(len(scores)) if len(scores) > 1 else 0
    out = Counter(r["outcome"] for r in rows)
    acts = [a for r in rows for a in r["acts"] if a["right"] is not None]
    calls = [c for r in rows for c in r["calls"]]
    print(f"{name:<16} score {statistics.mean(scores):5.1f} +-{spread:4.1f} | " + ", ".join(f"{k} {v}" for k, v in sorted(out.items()))
          + f" | actions per game {len(acts) / len(rows):.1f}, right {100 * sum(a['right'] for a in acts) / max(1, len(acts)):.0f}%"
          + f" | {len(calls) / len(rows):.0f} calls a game, {sum('error' in c for c in calls)} errors, "
          + "answers in {:.1f}s, p90 {:.1f}s".format(*(sorted(c["seconds"] for c in calls if "seconds" in c)[int(q * sum("seconds" in c for c in calls))] for q in (0.5, 0.9))) if calls else "")


def _run(job):
    return RUN(job)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--agent", choices=["old", "story", "nothing"], default="story")
    p.add_argument("--arena", choices=list(ARENAS), default="rehearsal")
    p.add_argument("--games", type=int, default=12)
    p.add_argument("--first-seed", type=int, default=1)
    p.add_argument("--orgs", type=int, nargs="+", default=[1])
    p.add_argument("--rounds", type=int, help="instead of --games: this many games in a row against one attacker that remembers")
    p.add_argument("--ordinary", action="store_true", help="days without an attacker: does the agent leave people alone?")
    p.add_argument("--days", type=int, default=8, help="recorded ordinary days")
    p.add_argument("--answer-ticks", type=int, default=0, help="ticks until an answer lands. 0 = as long as it really took through Claude Code, two seconds a tick")
    p.add_argument("--effort", default="low")
    p.add_argument("--workers", type=int, default=12)
    p.add_argument("--set", nargs="*", default=[], metavar="NAME=VALUE")
    args = p.parse_args()
    (Game, card, to_args), (World, Memory) = ARENAS[args.arena], load_arena(args.arena)
    make = {"old": OldAgent, "nothing": lambda *a: type("N", (), {"turn": lambda s, b: None})(),
            "story": lambda arena, learned, later, options: StoryAgent(arena, learned, later, card, to_args, options)}[args.agent]
    client = None if args.agent == "nothing" else haiku.ClaudeCodeClient(90)
    days = {o: [ordinary_day(Game, World, 9000 + i, o) for i in range(args.days)] for o in args.orgs}
    if args.agent == "story":
        inventory = {o: Game(World, 0, o).inventory for o in args.orgs}
        raw, days = days, {o: Learned(inventory[o], days[o], card, dict(json_option(x) for x in args.set)) for o in args.orgs}
        if not any(x.startswith("bar=") for x in args.set):
            def prepare(o):
                return o, days[o].calibrate(inventory[o], raw[o], lambda: Later(client, args.answer_ticks, args.effort), card, to_args)
            with ThreadPoolExecutor(len(args.orgs)) as pool:
                for o, (bar, orders) in pool.map(prepare, args.orgs):
                    print(f"org {o}: on recorded ordinary days it would give {orders:.1f} orders a day, so the bar is {bar}")
    global RUN                                     # the games run in forked processes, which see this function as it is here
    if args.rounds:                                # one learning attacker for each organisation, the organisations side by side
        def RUN(org):
            memory = Memory()
            return [play(Game, World, make, args.first_seed + i, org, days, client, args, memory) for i in range(args.rounds)]
        with ProcessPoolExecutor(args.workers, get_context("fork")) as pool:
            rows = [r for s in pool.map(_run, args.orgs) for r in s]
        for org in args.orgs:
            print(f"org {org}, round by round:", " ".join(f"{r['score']:.0f}" for r in rows if r["org"] == org))
    else:
        def RUN(j):
            return play(Game, World, make, *j, days, client, args, None, not args.ordinary)
        jobs = [(args.first_seed + i, args.orgs[i % len(args.orgs)]) for i in range(args.games)]
        with ProcessPoolExecutor(args.workers, get_context("fork")) as pool:
            rows = list(pool.map(_run, jobs))
    summary(args.agent + (" ordinary" if args.ordinary else ""), rows)
    out = REPO / "runs" / f"{args.arena}-{args.agent}-{time.time_ns()}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(rows, ensure_ascii=False, default=str), encoding="utf-8")
    print(out.relative_to(REPO))


if __name__ == "__main__":
    main()
