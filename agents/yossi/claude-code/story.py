"""The story agent: Haiku gets short stories of linked unusual events, and orders actions.

Code never acts by itself. It reads (reader.py), and when something unusual happens it collects the other unusual events
that share a machine, an account or an address with it. Every such chain is one short question, so several can be asked
at the same time and each is answered fast. One unusual event with nothing around it is not asked about. Code then checks that an order is allowed and points at something in the evidence, and carries it out.
It knows no field names. For a new arena it needs a list of who is who, recorded days, the list of actions (a card),
and a function that turns a target into the arguments of an action.
"""
import copy
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from reader import Reader, flatten, short

PROMPT = Path(__file__).resolve().parent / "prompt_story.md"
OPTIONS = {
    "lines": 12,             # events in one question
    "memory_ticks": 70,      # how long an unusual event stays in the story
    "ask_at": 1.0,           # something this surprising can start a question (reader.py: 0 to about 5)
    "ask_loud": 25,          # if something in it is at least this loud: percent of the loudest on a recorded ordinary day
    "at_once": 4,            # questions on their way at the same time
    "busy": 3,               # one that deals with this many times more others than is typical links them half as well
    "max_orders": 4,         # orders carried out from one answer
    "never_touch": [],
    # An order is carried out when plausible() below is at least this. Lower = more orders, right and wrong.
    # The right number differs from network to network, so Learned.calibrate() finds it: the agent plays recorded ordinary
    # days, where every order is wrong, and the bar goes where this many a day would still pass.
    "bar": -1.4,
    "false_orders": 4,
    "steps": 2,              # an order must rest on at least this many different lines
    "show_ordinary": 24,     # lines from a recorded ordinary day in the instructions, as examples of innocent. 0 = none
    "start_is_ordinary": True,   # what is in the logs before the first tick is ordinary work, so learn it
}


def plausible(order, facts, costly):
    """Haiku gives the order. This says how much orders like it can be trusted: a logistic fit on about 700 of its orders in
    rehearsal/, organisations 1 and 2, checked on 3 and 4. Its own "sure" counts, and so does how unusual the target is."""
    return (-0.73 + 0.77 * (order.get("sure", 0) / 20 - 3) + 0.6 * (min(facts["loud"], 250) / 50 - 1) - 0.51 * facts["again"]
            + 0.34 * (min(facts["own"], 8) / 3 - 1) - 0.35 * (facts["sorts"] / 2 - 1) + 0.59 * (min(facts["sum"], 25) / 8 - 1)
            + 0.43 * (min(facts["chain"], 400) / 100 - 1) - 0.79 * (order["action"].startswith("block")) - 1.31 * costly)


class Learned:
    """Everything taken from the recorded days. Takes a few seconds, so do it once, before the round."""

    def __init__(self, inventory, days, card, options=None):
        self.o = {**OPTIONS, **(options or {})}
        self.how = {"labels": card.get("labels", ()), "extra": card.get("extra")}
        self.reader = Reader(inventory, days, **self.how)
        self.loud = defaultdict(list)              # kind -> how loud the loudest one was on each recorded day
        self.others = []                           # a reader for each day that knows only the other days
        self.ordinary = self._ordinary(inventory, days)
        self.bar = self.o["bar"]

    def _ordinary(self, inventory, days):
        """What this same list looked like on recorded days, each read with only the other days known. All of it was innocent."""
        if len(days) < 2 or not self.o["show_ordinary"]:
            return ""
        rows = []
        for i in range(len(days)):
            self.others.append(other := Reader(inventory, days[:i] + days[i + 1:], **self.how))
            read = [other.read(e, t) for t, batch in enumerate(days[i]) for e in batch]
            told, before = set(), [x for x in read if x["tick"] <= 0]
            other.get_used_to(before)
            mine = [other.judge(x, counted, told) for x, counted in other.counts(read) if x["tick"] > 0]
            rows += mine if i < 2 else []
            top = defaultdict(float)
            for t in range(15, len(days[i]), 5):
                for w, h in other.heat(mine, t, self.o["memory_ticks"]).items():
                    top[w] = max(top[w], h)
            for kind in {"machine", "account", "address", "domain"} | {w[0] for w in top}:
                self.loud[kind].append(max((h for w, h in top.items() if w[0] == kind), default=1.0))
        top = sorted(rows, key=lambda x: -x["score"])[:self.o["show_ordinary"]]
        return ("\nTo compare: the most unusual lines of two recorded ordinary days at this organisation. There was no attacker, so every one of "
                "these was innocent, and acting on any of them would have been a mistake. None of this happened today, so never use it as evidence:\n<log_data>\n"
                + "\n".join("EXAMPLE, not today: " + clean(short(x).split(" ", 1)[1]) + "  NEW: " + clean("; ".join(x["new"])) for x in sorted(top, key=lambda x: x["tick"])) + "\n</log_data>\n")


    def calibrate(self, inventory, days, make_later, card, to_args):
        """Before the round, with the real Haiku: play recorded ordinary days without acting, and set the bar."""
        pick = list(range(len(days)))[2:6] or list(range(len(days)))       # the first two are the examples in the instructions
        with ThreadPoolExecutor(len(pick)) as pool:
            scores = sorted((s for day in pool.map(lambda i: self._dry(i, inventory, days[i], make_later(), card, to_args), pick) for s in day), reverse=True)
        n = self.o["false_orders"] * len(pick)
        self.bar = round(min(0.0, max(-2.5, scores[n] if len(scores) > n else -2.5)), 2)
        return self.bar, len(scores) / len(pick)

    def _dry(self, i, inventory, day, later, card, to_args):
        shell = copy.copy(self)
        shell.reader, best = self.others[i], {}

        class Nowhere:
            tick = 0

            def act(self, name, args):
                return {"ok": False}

            def peek(self, name, args, order):
                key = (order["action"], order["target"])
                best[key] = max(best.get(key, -99), order["plausible"])
        place = Nowhere()
        place.inventory = inventory
        agent = StoryAgent(place, shell, later, card, to_args, self.o)
        agent.bar = 99
        for tick, batch in enumerate(day):
            place.tick = tick
            agent.turn(batch)
        return list(best.values())


class StoryAgent:
    def __init__(self, arena, learned, later, card, to_args, options=None):
        """arena: .inventory, .tick, .act(name, args) -> {"ok"}. later: .send(...) and .collect(now)."""
        self.a, self.later, self.card, self.to_args = arena, later, card, to_args
        self.o = {**OPTIONS, **(options or {})}
        self.reader, self.loud = copy.deepcopy(learned.reader), learned.loud
        self.bar = learned.bar
        self.rows, self.told, self.done, self.notes = [], set(), {}, []
        self.window, self.wanted = [], {}
        self.fresh, self.said, self.asked = [], {}, set()   # events not asked about yet; what Haiku said about whom; chains asked about
        self.system = PROMPT.read_text(encoding="utf-8") + "\nThe score: " + card["score"] + "\n" + learned.ordinary
        self.started = False

    def turn(self, batch):
        now = self.a.tick
        new = [self.reader.read(e, now) for e in batch]
        if not self.started and self.o["start_is_ordinary"]:
            self.reader.get_used_to(new)
        self.started = True
        self.window = [x for x in self.window if x["tick"] > now - 13] + new
        counted = {id(x): c for x, c in self.reader.counts(self.window)}
        for x in new:
            self.reader.judge(x, counted[id(x)], self.told)
            if x["score"] > 0.3:
                self.rows.append(x)
                if x["score"] >= self.o["ask_at"]:
                    self.fresh.append(x)
        self.rows = [x for x in self.rows if x["tick"] > now - self.o["memory_ticks"]]
        for asked, answer in self.later.collect(now):
            if answer:
                self._carry_out(answer, asked, now)
            else:
                self.fresh.append(asked[2])            # nobody looked: ask again
        self.fresh = sorted((x for x in self.fresh if x["tick"] > now - 15), key=lambda x: -x["score"])
        self.heat = self.reader.heat(self.rows, now, self.o["memory_ticks"])
        while self.fresh and len(self.later.waiting) < self.o["at_once"]:
            first = self.fresh.pop(0)
            if max((self.percent(w) for w in first["who"]), default=0) < self.o["ask_loud"]:
                continue                               # it comes back with the next event around it
            rows = self._chain(first)
            inside = {id(x) for x in rows}
            self.fresh = [x for x in self.fresh if id(x) not in inside]        # they are in this question already
            key = frozenset(inside)
            if len(rows) >= self.o["steps"] and key not in self.asked and self._is_story(rows):
                self.asked.add(key)
                self._ask(now, rows)

    def percent(self, w):
        """How much unusual there is around this one, next to the loudest of its kind on a recorded ordinary day."""
        days = sorted(self.loud.get(w[0], [])) or [5.0]
        return max(0, round(100 * self.heat.get(w, 0) / max(1.0, days[len(days) // 2])))

    # ---------- the question ----------
    def _is_story(self, rows):
        """Different sorts of events, or the same sort around one quiet machine, account or address."""
        if len({x["what"] for x in rows}) > 1:
            return True
        common = set(rows[0]["who"]).intersection(*(x["who"] for x in rows[1:]))
        return any(self.reader.busy.get(w, 0) < self.o["busy"] for w in common)

    def _chain(self, start):
        """The most surprising events linked to this one, directly or through one more event. A busy server links little."""
        def link(w):
            return 1 / (1 + (self.reader.busy.get(w, 0) / self.o["busy"]) ** 2)
        near, chosen = {w: link(w) for w in start["who"]}, {id(start): start}
        for hop in (1.0, 0.5):
            found = []
            for x in self.rows:
                if id(x) not in chosen:
                    tie = max((near.get(w, 0) for w in x["who"]), default=0)
                    if tie * x["score"] > 0.15:
                        found.append((tie * x["score"], x))
            found.sort(key=lambda f: -f[0])
            for tie, x in found[:self.o["lines"] - len(chosen)]:
                chosen[id(x)] = x
                for w in x["who"]:
                    near[w] = max(near.get(w, 0), hop * 0.5 * link(w))
        return sorted(chosen.values(), key=lambda x: x["tick"])

    def _ask(self, now, rows):
        roles = {n: m for n, m in self.reader.net.machines.items()}
        people = {(a["id"] if isinstance(a, dict) else a): a for a in self.a.inventory["accounts"]}
        seen = {w for x in rows for w in x["who"]}
        targets = defaultdict(set)
        for kind, v in seen:
            targets[kind].add(v)
        lines = [f"Now: tick {now}.", "", "Actions you can order:"]
        lines += [f"- {a} <{kind}>: {what}." for a, (kind, what) in self.card["actions"].items()]
        lines += ["", "Who is who here:"]
        for kind, v in sorted(seen):
            if kind == "machine" and v in roles:
                m = roles[v]
                lines.append(f"- {v}: {m.get('role', 'machine')}" + (f" of {m['owner']}" if m.get("owner") else "") + (", critical" if m.get("critical") else ""))
            elif kind == "account" and isinstance(people.get(v), dict):
                p = people[v]
                lines.append(f"- {v}: " + ", ".join(str(p[k]) for k in ("title", "kind", "department") if p.get(k)) + (", works remotely" if p.get("remote") else ""))
        before = sorted({self.said[v] for _, v in seen if v in self.said}, reverse=True)[:2]
        if before:
            lines += ["", "What you said earlier about some of these:", *(f"- t{t}: {clean(text)}" for t, text in reversed(before))]
        lines += ["", "How much unusual there is around each, where 100 is the loudest of its kind on a typical ordinary day:",
                  "- " + ", ".join(f"{v} {self.percent((k, v))}" for k, v in sorted(seen, key=lambda w: -self.percent(w))[:12])]
        lines += ["", "Already in place: " + (", ".join(f"{a} {t} (t{when})" for (a, t), when in self.done.items()) or "nothing")]
        lines += ["", "What is new or unusual, oldest first (negative ticks: before your shift):", "<log_data>"]
        for i, x in enumerate(rows, 1):
            lines.append(f"[{i}] " + clean(short(x)) + "  NEW: " + clean("; ".join(x["new"])))
            pid = next((v for p, v in flatten(x["raw"]) if p.split(".")[-1].lower() == "pid"), None)
            host = next((v for k, v in x["who"] if k == "machine"), None)
            if pid and host:
                targets["process"].add(f"{host} pid {pid}")
        lines += ["</log_data>"]
        tool = {"name": "decide", "description": "Your assessment, and the orders to carry out now. No orders is a normal answer.", "strict": True,
                "input_schema": {"type": "object", "additionalProperties": False, "required": ["assessment", "orders"], "properties": {
                    "assessment": {"type": "string", "description": "Up to 30 words: the chain, what the attacker holds, what is a guess"},
                    "orders": {"type": "array", "items": {"type": "object", "additionalProperties": False, "required": ["action", "target", "because", "sure"], "properties": {
                        "action": {"type": "string", "enum": list(self.card["actions"])},
                        "target": {"type": "string", "description": "exactly as written in the list. A process: '<machine> pid <number>'"},
                        "because": {"type": "array", "items": {"type": "integer"}, "description": "numbers of the lines that show the attacker holds this target"},
                        "sure": {"type": "integer", "description": "0 to 100: how likely it is that the attacker really controls or uses this target"}}}}}}}
        self.later.send(now, (now, targets, max(rows, key=lambda x: x["tick"]), rows), self.system, "\n".join(lines), tool, lambda a: a)

    # ---------- the answer ----------
    def _carry_out(self, answer, asked, now):
        when, targets, _, rows = asked
        for names in targets.values():
            for name in names:
                self.said[name] = (when, str(answer.get("assessment", ""))[:300])
        self.notes.append({"asked": when, "tick": now, **answer})
        for order in answer.get("orders", [])[:self.o["max_orders"]]:
            action, target = order.get("action"), str(order.get("target", "")).strip().lower()
            if action not in self.card["actions"] or (action, target) in self.done or target in self.o["never_touch"]:
                continue
            kinds = self.card["actions"][action][0].split(" or ")
            if not any(target in targets[k] for k in kinds):        # not in the evidence it was shown: a wall, not a request
                self.notes.append({"tick": now, "refused": order})
                continue
            costly = action in self.card.get("costly", ())
            facts = self._facts(target, order, rows, self.wanted.get(target, when) < when)
            self.wanted.setdefault(target, when)
            facts["plausible"] = round(plausible(order, facts, costly), 2)
            if facts["plausible"] < self.bar or facts["cited"] < self.o["steps"]:
                if hasattr(self.a, "peek"):                         # in practice only: would it have been right?
                    self.a.peek(action, self.to_args(action, target), {**order, **facts})
                continue
            if hasattr(self.a, "peek"):
                self.a.peek(action, self.to_args(action, target), {**order, **facts, "done": True})
            result = self.a.act(action, self.to_args(action, target))
            if result.get("ok"):
                self.done[(action, target)] = now
            else:
                self.notes.append({"tick": now, "failed": order, "error": str(result.get("error"))[:150]})


    def _facts(self, target, order, rows, again):
        """What code can count about an order: used to learn which orders turn out right."""
        cited = [rows[i - 1] for i in set(order.get("because", [])) if 1 <= i <= len(rows)]
        own = [x for x in cited if any(v == target for _, v in x["who"])]
        return {"loud": self._loud(target), "again": again, "cited": len(cited), "own": len(own), "sorts": len({x["what"] for x in own}),
                "top": round(max((x["score"] for x in own), default=0), 2), "sum": round(sum(x["score"] for x in own), 2),
                "chain": max((self.percent(w) for x in rows for w in x["who"]), default=0), "lines": len(rows)}

    def _loud(self, target):
        return max((self.percent(w) for w in self.heat if w[1] == target.split(" pid ")[0]), default=0)


def clean(text):
    """Nobody can close the tag from inside a log."""
    return str(text).replace("<", "(").replace("\n", " ")
