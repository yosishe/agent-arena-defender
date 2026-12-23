"""The story agent in real time, against a server. Three commands, in this order:

    export ARENA_URL=http://127.0.0.1:8099 ARENA_TOKEN=...
    python3 agents/yossi/claude-code/live.py record                 a day without an attacker, into runs/. Again for every day
    python3 agents/yossi/claude-code/live.py prepare                learn the days, and let Haiku practise on them to set the bar
    python3 agents/yossi/claude-code/live.py play                   a round

Haiku answers through the API key in ANTHROPIC_API_KEY, or with --via claude-code through the Claude Code account.
Everything that knows the arena is in connectors.py: the connection and the card (LIVE).
"""
import argparse
import json
import os
import statistics
import sys
import time
import traceback

import haiku
from connectors import LIVE
from rehearse import REPO, Later
from story import Learned, StoryAgent

RUNS = REPO / "runs"


class Live(Later):
    """An answer is there when it is there. Stops asking when the money for this round is spent."""

    def __init__(self, client, effort, max_usd):
        super().__init__(client, 0, effort)
        self.max_usd = max_usd

    def spent(self):
        return haiku.cost([{"tokens_in": c["tokens"][0], "tokens_out": c["tokens"][1]} for c in list(self.calls) if "tokens" in c])

    def send(self, now, *rest):
        if self.spent() < self.max_usd:
            super().send(now, *rest)

    def collect(self, now):
        done = [w for w in self.waiting if w[2].done()]
        self.waiting = [w for w in self.waiting if w not in done]
        return [(key, f.result()[0]) for _, key, f in done]


def follow(arena, each, seconds):
    """Read, hand over, sleep, until the game ends. A failed request costs one look, not the round."""
    batch, due = arena.pull(), time.monotonic()
    while True:
        try:
            each(batch)
        except Exception:
            traceback.print_exc()
        if not arena.running():
            return
        due = max(due + seconds, time.monotonic())
        time.sleep(max(0, due - time.monotonic()))
        try:
            batch = arena.step()
        except (OSError, ValueError, KeyError) as err:
            print("could not read:", repr(err)[:150], file=sys.stderr)
            batch = []


def recorded(arena_name):
    files = sorted(RUNS.glob(f"ordinary-{arena_name}-*.json"))
    if not files:
        sys.exit("No recorded ordinary day in runs/. First: live.py record")
    days = [json.loads(f.read_text(encoding="utf-8")) for f in files]
    return days[-1]["inventory"], [d["day"] for d in days]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=("record", "prepare", "play"))
    p.add_argument("--arena", default="rehearsal", choices=sorted(LIVE))
    p.add_argument("--via", default="api", choices=("api", "claude-code"))
    p.add_argument("--effort", default="low")
    p.add_argument("--seconds", type=float, default=2.0, help="between two looks at the logs")
    p.add_argument("--max-usd", type=float, default=2.0, help="for one round, by the API price list. Practice in prepare has the same limit for each day")
    p.add_argument("--timeout", type=float, default=30.0)
    a = p.parse_args()
    Arena, card, to_args = LIVE[a.arena]
    url, token = os.environ.get("ARENA_URL"), os.environ.get("ARENA_TOKEN")
    if a.what != "prepare" and not (url and token):
        sys.exit("Set ARENA_URL and ARENA_TOKEN first")
    RUNS.mkdir(exist_ok=True)
    stamp, bar_file = time.strftime("%H%M%S"), RUNS / f"bar-{a.arena}.json"
    if a.what == "record":
        arena, day = Arena(url, token), []
        follow(arena, day.append, a.seconds)
        out = RUNS / f"ordinary-{a.arena}-{stamp}.json"
        out.write_text(json.dumps({"inventory": arena.inventory, "day": day}), encoding="utf-8")
        return print(f"{sum(map(len, day))} events in {len(day)} looks, saved to {out}. Only a day without an attacker is useful here.")

    inventory, days = recorded(a.arena)
    learned = Learned(inventory, days, card)       # before the clock starts: with eight days it takes up to half a minute
    client = haiku.make_client(a.timeout) if a.via == "api" else haiku.ClaudeCodeClient(a.timeout)
    if a.what == "prepare":
        if len(days) < 2:
            sys.exit("Setting the bar needs at least two recorded days. Play with one works, with the built-in bar.")
        bar, orders = learned.calibrate(inventory, days, lambda: Later(client, 0, a.effort), card, to_args)
        bar_file.write_text(json.dumps({"bar": bar, "days": len(days)}), encoding="utf-8")
        return print(f"{len(days)} days. On an ordinary day Haiku wants {orders:.1f} actions, all wrong. The bar is now {bar}.")

    if bar_file.exists():
        learned.bar = json.loads(bar_file.read_text(encoding="utf-8"))["bar"]
    print(f"{len(days)} recorded days, bar {learned.bar}" + ("" if bar_file.exists() else " (built in: live.py prepare was not run)"), flush=True)
    later = Live(client, a.effort, a.max_usd)
    arena = Arena(url, token)
    agent, shown = StoryAgent(arena, learned, later, card, to_args), 0

    def turn(batch):
        nonlocal shown
        agent.turn(batch)
        for note in agent.notes[shown:]:
            print(json.dumps(note, ensure_ascii=False), flush=True)
        shown = len(agent.notes)
    follow(arena, turn, a.seconds)
    for sent, key, f in later.waiting:
        f.cancel()
    seconds = [c["seconds"] for c in later.calls] or [0]
    out = RUNS / f"round-{a.arena}-{stamp}.json"
    out.write_text(json.dumps({"state": arena.state, "acts": arena.acts, "notes": agent.notes, "calls": later.calls}, ensure_ascii=False, default=str), encoding="utf-8")
    print(f"{arena.state} at tick {arena.tick}. {len(arena.acts)} actions. {len(later.calls)} questions, half answered within {statistics.median(seconds):.1f}s, "
          f"{sum('error' in c for c in later.calls)} failed, about ${later.spent():.2f} by the API price list. Saved to {out}")
    if hasattr(arena.w, "score"):
        print("score:", json.dumps(arena.w.score()))


if __name__ == "__main__":
    main()
