"""Compare defender DESIGNS on the practice arena, free and offline.

    python3 research/agents/design_check.py            # from the repo root, about half a minute
    python3 research/agents/design_check.py --quick    # fewer seeds

Needs shared/ from PR #4 (which includes PR #3).

No model is called here. Where a design needs a judge, a STAND-IN answers: it knows the
truth and is wrong at a rate we choose. So this file can show what the structure around
the model is worth (memory, delay, who waits for whom, how often we ask). It says NOTHING
about how well Haiku itself judges. Only a run with a real key can show that.
"""
import argparse
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from shared.arena.sim import ATTACKERS, USERS, Simulation
    from shared.defender import rules
except ImportError as err:
    raise SystemExit(f"Needs the practice arena from PR #4 (branch agent-blindspot-debrief): {err}")

WINDOW = 6         # what the fixed detectors see today
MEMORY = 24        # how long a case remembers evidence
MAX_PER_TICK = 3


# ---------- a second arena, so a design cannot win only by fitting the first one ----------
class HardArena(Simulation):
    """The same game with things the practice arena is missing (our guesses): employees who
    log in from home, mistype and sometimes give up; strangers on the internet who scan
    everyone; a regular employee who is made administrator for a good reason; and malware
    that carries the name of a normal program."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.extra = random.Random(f"extra-{kw.get('seed')}")
        self.home = {u: f"192.0.2.{10 + i}" for i, u in enumerate(USERS)}
        self.malware = self.extra.choice(["teams.exe", "zoom.exe", "chrome.exe"])

    def _benign(self):
        super()._benign()
        r = self.extra
        if r.random() < 0.25:                          # remote work
            user = r.choice(USERS)
            ip = self.home[user] if r.random() < 0.8 else f"192.0.2.{r.randint(100, 250)}"
            host = r.choice(["ws-01", "ws-02", "ws-03"])
            while r.random() < 0.4:
                self._log("auth", user=user, host=host, src_ip=ip, success=False)
            if r.random() < 0.85:                      # the rest give up and call IT
                self._log("auth", user=user, host=host, src_ip=ip, success=True)
        if r.random() < 0.10:                          # the internet scans everyone
            ip = f"198.18.0.{r.randint(1, 250)}"
            for _ in range(r.randint(1, 8)):
                self._log("conn", src_ip=ip, dst_host="srv-files", port=r.choice([22, 80, 443, 445, 3389, 8080]))
        if r.random() < 0.01:                          # a legitimate promotion
            self._log("group_change", user=r.choice(USERS), group="Administrators", host="srv-files")


def outside(ip):
    return bool(ip) and not str(ip).startswith(("10.", "host:"))


# ---------- the case file: evidence grouped by what the attacker is after ----------
def build_cases(events):
    """{(action, target): {sign, ...}}. Each sign is a different kind of evidence."""
    signs = defaultdict(set)
    ports, sources, fails = defaultdict(set), defaultdict(set), defaultdict(int)
    fan, sent = defaultdict(set), defaultdict(int)
    bad_accounts, worked = defaultdict(set), set()
    for e in events:
        k, src = e["kind"], str(e.get("src_ip", ""))
        if k == "conn" and outside(src):
            ports[src].add(e["port"])
        elif k == "conn" and src.startswith("host:"):
            fan[src[5:]].add(e["dst_host"])
        elif k == "auth" and outside(src):
            key = (e["user"], src)
            if not e["success"]:
                fails[key] += 1
                sources[e["user"]].add(src)
            else:
                if fails[key] >= 3 and key not in worked:
                    bad_accounts[e["user"]].add("outside login after 3+ failures, address never seen before")
                worked.add(key)
        elif k == "group_change" and e["group"].lower().startswith("admin"):
            bad_accounts[e["user"]].add("became administrator")
        elif k == "proc" and e["name"] not in rules.KNOWN_PROCESSES:
            signs[("kill_process", e["name"])].add("unknown program")
            bad_accounts[e["user"]].add("ran an unknown program")
        elif k == "transfer" and outside(e["dst_ip"]):
            sent[(e["host"], e["dst_ip"])] += e["bytes"]
    for ip, p in ports.items():
        if len(p) >= 3:
            signs[("block_ip", ip)].add("touched 3+ ports")
        if len(p) >= 5:
            signs[("block_ip", ip)].add("touched 5+ ports")
    for user, ips in sources.items():
        total = sum(fails[(user, ip)] for ip in ips)
        known = [ip for ip in ips if (user, ip) in worked]
        if total >= 3 and len(known) < len(ips):
            bad_accounts[user].add("3+ failures from an outside address that never logged in")
        for ip in ips:
            if ("block_ip", ip) in signs:
                bad_accounts[user].add("failures from an address that scanned us")
    for e in events:                                   # a stolen password moves between machines
        src = str(e.get("src_ip", ""))
        if e["kind"] == "auth" and e["success"] and src.startswith("host:"):
            bad_accounts[e["user"]].add("logged in to a machine from another machine")
            if len(fan[src[5:]]) >= 2:
                bad_accounts[e["user"]].add("used on a host that is spreading")
    for user, s in bad_accounts.items():
        signs[("disable_account", user)] |= s
    for host, dsts in fan.items():
        if len(dsts) >= 2:
            signs[("isolate_host", host)].add("opened connections to 2+ internal hosts")
        if len(dsts) >= 3:
            signs[("isolate_host", host)].add("opened connections to 3+ internal hosts")
        users = {e["user"] for e in events if e["kind"] == "auth" and e.get("src_ip") == f"host:{host}"}
        if users & {u for (a, u), s in signs.items() if a == "disable_account"}:
            signs[("isolate_host", host)].add("used by a suspicious account")
    for (host, ip), total in sent.items():
        if total >= 20_000_000:
            signs[("block_ip", ip)].add("received a lot of data")
            if ("isolate_host", host) in signs:
                signs[("isolate_host", host)].add("sent a lot of data out")
    return signs


# ---------- the stand-in for a model ----------
class StandIn:
    """Knows the truth, answers wrongly with probability `error`. votes=3 is a majority of three
    answers whose mistakes are independent: the best case for voting, real mistakes tend to repeat."""

    def __init__(self, sim, error, votes=1):
        self.sim, self.error, self.votes = sim, error, votes
        self.rng = random.Random(f"judge-{sim.attacker}-{sim.busy}-{sim.attacker_ip}")

    def says_act(self, action, target):
        s = self.sim
        truth = {"block_ip": target in s.attacker_ips, "disable_account": target == s.victim_user and s.stage_index >= 1,
                 "isolate_host": target in s.compromised_hosts, "kill_process": target == s.malware}[action]
        yes = sum(truth != (self.rng.random() < self.error) for _ in range(self.votes))
        return yes * 2 > self.votes


class Design:
    """One loop for all designs. Differences are switches, so a result can be traced to one switch."""

    def __init__(self, sim, source="rules", guard=False, judge=None, ask="never", blocking=False,
                 memory=MEMORY, need=2, hide=None, fast=1, slow=3):
        self.sim, self.source, self.guard, self.judge = sim, source, guard, judge
        self.ask, self.blocking, self.fast, self.slow = ask, blocking, fast, slow
        self.memory, self.need, self.hide = memory, need, hide or (lambda e: False)
        self.seen, self.due, self.asked = 0, {}, {}       # due: action -> tick when it takes effect
        self.history, self.busy_until, self.calls = [], -1, 0

    def __call__(self, sim):
        now = sim.tick
        if self.blocking and now < self.busy_until:
            return                                      # the whole defender is waiting for an answer
        new = [e for e in sim.query_logs(since=self.seen + 1, limit=10_000) if not self.hide(e)]
        self.history = [e for e in self.history + new if e["tick"] > now - self.memory]
        self.seen = now
        sure, unsure = self._candidates(now)
        if self.ask == "all":
            sure, unsure = [], [(c, n) for c, n in unsure + [(c, 9) for c in sure]]
        for c in [c for c in sure if self._ok(c, now + self.fast)][:MAX_PER_TICK]:
            self._act(c, self.fast)
        if self.ask == "never":
            return
        batch = [(c, n) for c, n in unsure if self._ok(c, now + self.slow) and self.asked.get(c, 0) < n]
        if not batch or now < self.busy_until:
            return
        self.calls += 1
        self.busy_until = now + self.slow
        yes = []
        for c, n in batch:
            self.asked[c] = n
            if self.judge.says_act(*c):
                yes.append(c)
        for c in yes[:MAX_PER_TICK]:
            self._act(c, self.slow)

    def _candidates(self, now):
        if self.source == "rules":
            window = [e for e in self.history if e["tick"] > now - WINDOW]
            sure = [(a, t) for _, a, t in rules.detect(window)]
            weak = []
            if self.ask != "never":                     # like PR #4: weak hints also reach the model
                weak = [(c, len(s)) for c, s in build_cases(self.history).items() if c not in sure]
            return list(dict.fromkeys(sure)), weak
        cases = build_cases(self.history)
        order = {"disable_account": 0, "isolate_host": 1, "block_ip": 2, "kill_process": 3}
        ranked = sorted(cases.items(), key=lambda kv: (order[kv[0][0]], -len(kv[1])))
        return ([c for c, s in ranked if len(s) >= self.need],
                [(c, len(s)) for c, s in ranked if len(s) < self.need])

    def _ok(self, c, would_land):
        # a slow answer that is still on its way must not stop the code from acting sooner
        if c in self.due and self.due[c] <= would_land:
            return False
        action, target = c
        return not (self.guard and action == "block_ip" and not outside(target))

    def _act(self, c, delay):
        self.due[c] = self.sim.tick + delay
        self.sim.delay = delay
        self.sim.take_action(*c)


def designs(error, slow, fast=1, **extra):
    t = dict(fast=fast, slow=slow, guard=True, **extra)
    return {
        "1 rules (today)":          lambda s: Design(s, **{**t, "guard": False}),
        "2 rules + code guard":     lambda s: Design(s, **t),
        "3 case file, code only":   lambda s: Design(s, source="case", **t),
        "4 everything via model":   lambda s: Design(s, judge=StandIn(s, error), ask="all", blocking=True, **t),
        "5 two paths":              lambda s: Design(s, source="case", judge=StandIn(s, error), ask="unsure", **t),
        "6 two paths, 3 votes":     lambda s: Design(s, source="case", judge=StandIn(s, error, 3), ask="unsure", **t),
        "7 two paths, code waits":  lambda s: Design(s, source="case", judge=StandIn(s, error), ask="unsure",
                                                     blocking=True, **t),
    }


# What if the real arena does not show one kind of evidence, or the attacker avoids leaving it?
BLIND_SPOTS = {
    "all evidence": None,
    "no scan": lambda e: e["kind"] == "conn" and outside(e.get("src_ip")),
    "no failed login": lambda e: e["kind"] == "auth" and not e["success"] and outside(e.get("src_ip")),
    "no admin change": lambda e: e["kind"] == "group_change",
    "no processes": lambda e: e["kind"] == "proc",
    "none of the 4": lambda e: any(f(e) for k, f in BLIND_SPOTS.items() if f and k != "none of the 4"),
}


def run(make, arena, seeds, attackers=ATTACKERS):
    out = []
    for attacker in attackers:
        for busy in (False, True):
            for seed in seeds:
                sim = arena(seed=seed, attacker=attacker, busy=busy, noise=3.0 if busy else 1.0)
                d = make(sim)
                r = sim.run(d)
                out.append((attacker, r.score, r.stopped, r.false_positives, d.calls))
    return out


def score(rows):
    return statistics.mean(r[1] for r in rows)


def line(rows):
    m = statistics.mean
    by = "".join(f"{score([r for r in rows if r[0] == a]):>10.0f}" for a in ATTACKERS)
    return (f"{score(rows):>7.1f}{100 * m(r[2] for r in rows):>8.0f}%{m(r[3] for r in rows):>8.2f}"
            f"{m(r[4] for r in rows):>7.1f}{by}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--quick", action="store_true")
    p.add_argument("--dev", action="store_true", help="the seeds the designs were written against")
    args = p.parse_args()
    seeds = range(0, 25) if args.dev else range(1000, 1025 if args.quick else 1100)

    print("Code acts after 1 tick, model after 3. The stand-in judge is wrong 10% of the time.")
    head = f"{'':<30}{'score':>7}{'stopped':>9}{'wrong':>8}{'calls':>7}" + "".join(f"{a:>10}" for a in ATTACKERS)
    for name, arena in (("A. practice arena (PR #3)", Simulation), ("B. hard arena", HardArena)):
        print(f"\n== {name} ==\n{head}")
        for label, make in designs(0.10, 3).items():
            print(f"{label:<30}{line(run(make, arena, seeds))}")

    print(f"\n== C. which part of the case file earns the gain? code only, hard arena ==\n{head}")
    for label, kw in (("long memory, 2 signs", {}), ("short memory (6 ticks)", dict(memory=6)),
                      ("acts on 1 sign", dict(need=1)), ("waits for 3 signs", dict(need=3))):
        print(f"{label:<30}{line(run(lambda s: Design(s, source='case', guard=True, **kw), HardArena, seeds))}")

    print("\n== D. one kind of evidence is missing. average score, hard arena ==")
    print(f"{'':<30}" + "".join(f"{k:>17}" for k in BLIND_SPOTS))
    for key in ("1 rules (today)", "3 case file, code only", "5 two paths"):
        cells = [score(run(designs(0.10, 3, hide=h)[key], HardArena, seeds)) for h in BLIND_SPOTS.values()]
        print(f"{key:<30}" + "".join(f"{c:>17.1f}" for c in cells))

    print("\n== E. how good and how fast must the judge be? average score, hard arena ==")
    print(f"{'':<38}" + "".join(f"{f'{t} ticks':>10}" for t in (1, 3, 6, 10)))
    for key in ("4 everything via model", "5 two paths", "6 two paths, 3 votes", "7 two paths, code waits"):
        for err in (0.0, 0.1, 0.3, 0.5):
            cells = [score(run(designs(err, t)[key], HardArena, seeds)) for t in (1, 3, 6, 10)]
            print(f"{f'{key}, {err:.0%} wrong':<38}" + "".join(f"{c:>10.1f}" for c in cells))


if __name__ == "__main__":
    main()
