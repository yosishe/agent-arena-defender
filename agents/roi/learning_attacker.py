"""An attacker that learns: it tries many attack plans on our defender and keeps what works.

Plays only inside the offline simulator (log events, no real systems). No model and no key.
A plan is a set of choices (how to get in, how fast, how much data...). Each round the best
plans survive and are changed a little, so the attacker drifts to what our defender misses.

    python agents/roi/learning_attacker.py            # learn, then test the best plans on fresh games
"""
import json
import random
import statistics
import sys
import time
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "agents/yossi/claude-code"), str(ROOT)]

import arenas
import bench
import challenge as ch
from offices import OFFICES

MAX_TICKS = 200                       # long enough for a slow attacker to finish
CHOICES = {
    "entry": ["guess", "stolen", "inside", "attachment"],
    "tries": [1, 3, 6],               # wrong passwords per step, when guessing
    "scan": [0, 1, 5],                # ports touched per step from outside
    "addresses": [1, 2, 4],           # outside addresses it can switch between
    "calls_home": [False, True],      # a program that calls home, so blocking needs no new login
    "tool": ["own", "ordinary", "none"],   # its own program, one the office uses, or nothing
    "admin": [False, True],
    "look": [0, 1, 3],                # machines it probes per step
    "source": ["host", "ip"],         # how the log names the machine it moves from: name, or desk address
    "second_user": [False, True],     # moves on with a colleague's password
    "megabytes": [1, 6, 60],          # per upload
    "places": [1, 3],                 # addresses it sends the data to
    "gap": [1, 2, 4, 7],              # ticks between steps
}


def learned(office, plan):
    """The attacker with this plan, in one of the four offices. The office itself does not change."""
    base = OFFICES[office]

    class Learned(base):
        START, STEPS, GAPS = (2, 8), (3, 3, 3, 2, 3), ([plan["gap"]],) * 5
        IMPLANT, SENDS_DATA = plan["calls_home"], True

        def setup(self):
            super().setup()
            m = self.mind
            self.compromised_hosts, self.bad_hosts, self.bad_accounts, self.stolen_accounts = set(), set(), set(), set()
            self.victim_user, self.colleague = m.sample(self.users, 2)
            self.foothold = self.desk[self.victim_user]
            self.lateral_target = m.choice([s for s in self.servers if s != "mgmt"])
            self.pool = [self._outside_ip(m) for _ in range(plan["addresses"])]
            self.drops = [self._outside_ip(m) for _ in range(plan["places"])]
            own = plan["tool"] == "own" or plan["entry"] == "attachment"
            self.programs = m.sample(["upd8.exe", "winhlp.ps1", "synchost.bin"], 2) if own else []
            if plan["entry"] in ("stolen", "inside"):
                self.stolen_accounts = {self.victim_user}

        def _enter(self, login):
            here, user = self.foothold, self.victim_user
            if here in self.isolated_hosts or user in self.disabled_accounts:
                self.stopped = True
                return
            if login:
                self._evil("auth", user=user, host=here, src_ip=self.attacker_ip, success=True)
            self.stolen_accounts.add(user)
            self.bad_accounts.add(user)
            self._own(here)

        def _from(self):
            here = self.foothold
            owner = next((u for u in self.users if self.desk[u] == here), None)
            return self.ip[owner] if plan["source"] == "ip" and owner else f"host:{here}"

        def _inside(self, kind, **kw):
            """An event whose source may be an employee's desk address: that address stays innocent."""
            before = set(self.attacker_ips)
            self._evil(kind, src_ip=self._from(), **kw)
            self.attacker_ips = before

        def _use_tool(self):
            if plan["tool"] == "none" and not self.malware:
                return
            name = self.malware or self.mind.choice(["chrome.exe", "excel.exe"])
            self._evil("proc", host=self.foothold, user=self._account(), name=name)

        def play(self, stage, step, last):
            m = self.mind
            if plan["calls_home"] and self.bad_hosts and self.pool:
                self._evil("transfer", host=self.foothold, dst_ip=self.pool[0], bytes=m.randint(2_000, 60_000))
            if stage == 0:
                way = plan["entry"]
                if way in ("inside", "attachment"):
                    if step == 0:
                        self._enter(login=False)
                        if way == "attachment" and not self.stopped:
                            self._use_tool()
                    return
                self.attacker_ip = self.pool[step % len(self.pool)]
                for _ in range(plan["scan"]):
                    self._evil("conn", src_ip=self.attacker_ip, dst_host=m.choice(self.servers), port=m.choice([21, 22, 80, 135, 443, 445, 1433, 3389, 5985]))
                if way == "guess" and not last:
                    for _ in range(plan["tries"]):
                        self._evil("auth", mark_user=False, user=self.victim_user, host=self.foothold, src_ip=self.attacker_ip, success=False)
                if last:
                    self._enter(login=True)
            elif stage == 1:
                self._use_tool()
                if last and plan["admin"]:
                    self._evil("group_change", user=self._account(), group="Administrators", host=self.foothold)
                if last and plan["second_user"] and self.colleague not in self.disabled_accounts:
                    self.stolen_accounts.add(self.colleague)
                    self.victim_user = self.colleague
            elif stage == 2:
                for h in m.sample([h for h in self.workstations + self.servers if h != self.foothold], plan["look"]):
                    self._inside("conn", dst_host=h, port=m.choice([443, 445, 3389]))
            elif stage == 3:
                if step == 0:
                    left = self._free([self.lateral_target]) or self._free(self.servers)
                    if left:
                        self.lateral_target = left[0]
                        self._inside("conn", dst_host=left[0], port=445)
                        self._inside("auth", user=self._account(), host=left[0], success=True)
                        self._own(left[0])
                else:
                    self._use_tool()
            else:
                size = plan["megabytes"] * 1_000_000
                self._send(size // 2, size, turn=step)
    return Learned


def play_one(job):
    """One game. Returns (points for the defender, did the attacker finish, wrong actions)."""
    office, plan, seed, challenge_name = job
    c = ch.load(challenge_name)
    cls = learned(office, plan)

    def make(quiet=False):
        return OFFICES[office](seed=seed, quiet=True) if quiet else cls(seed=seed)
    make.office = (office, seed)
    sim = make()
    adapter = bench.GameAdapter(sim, c)
    log = arenas.recording(make)
    defender = bench.ours(ch.load_settings(challenge_name), c)(adapter, sim, log)
    result = sim.run(defender, max_ticks=MAX_TICKS)
    return ch.score(result, adapter.wrong, c), sim.won, len(adapter.wrong)


def test(pool, plans, seeds, challenge_name="default"):
    """[(defender's average score, share of games the attacker finished, wrong actions)] for each plan."""
    jobs = [(o, p, s, challenge_name) for p in plans for o in OFFICES for s in seeds]
    games = pool.map(play_one, jobs, chunksize=8)
    n = len(jobs) // len(plans)
    return [tuple(statistics.mean(g[i] for g in games[k * n:(k + 1) * n]) for i in range(3)) for k in range(len(plans))]


def learn(pool, seconds=45, size=20, seeds=range(4), start=0, challenge_name="default"):
    r, seen, began, rounds = random.Random(start), {}, time.time(), 0
    crowd = [{k: r.choice(v) for k, v in CHOICES.items()} for _ in range(size)]
    while time.time() - began < seconds:
        fresh = [p for p in crowd if json.dumps(p) not in seen]
        for p, res in zip(fresh, test(pool, fresh, seeds, challenge_name) if fresh else []):
            seen[json.dumps(p)] = res
        best = sorted(seen, key=lambda k: seen[k][0])[:6]
        rounds += 1
        print(f"round {rounds}: {len(seen)} plans tried, defender's score against the best plan {seen[best[0]][0]:.0f}, average of all {statistics.mean(v[0] for v in seen.values()):.0f}", flush=True)
        crowd = []
        while len(crowd) < size:
            a, b = json.loads(r.choice(best)), json.loads(r.choice(best))
            crowd.append({k: r.choice(v) if r.random() < 0.15 else r.choice([a[k], b[k]]) for k, v in CHOICES.items()})
    return seen


def main():
    with Pool() as pool:
        seen = learn(pool)
        best = [json.loads(k) for k in sorted(seen, key=lambda k: seen[k][0])[:5]]
        print("\nThe five best plans, on 80 games each that it did not learn on:")
        for p, (score, won, wrong) in zip(best, test(pool, best, range(1000, 1020))):
            print(f"  defender's score {score:.0f}, attacker finished {won:.0%}, wrong actions {wrong:.2f}: {json.dumps(p)}")
        print("\nWhich choice hurts us most (defender's average score over all plans tried):")
        for k, values in CHOICES.items():
            print(f"  {k:<12}" + "  ".join(f"{v}: {statistics.mean(x):.0f}" for v in values
                  if (x := [s[0] for q, s in seen.items() if json.loads(q)[k] == v])))


if __name__ == "__main__":
    main()
