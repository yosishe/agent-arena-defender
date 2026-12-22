"""Try unusual tricks on the learned attack plans. The attacker can't tell a decoy from a real server."""
import json, random, statistics, sys, time
from multiprocessing import Pool
import learning_attacker as la, try_fixes as tf
from learning_attacker import arenas, bench, ch, OFFICES

TRAPS = [f"srv-backup{i}" for i in range(1, 11)]
TRICKS = {                       # name: (settings, number of decoy servers)
    "now": ({}, 0),
    "memory 48": (dict(memory_ticks=48), 0),
    "memory 72": (dict(memory_ticks=72), 0),
    "1 decoy": (dict(tripwires=TRAPS[:1]), 1),
    "3 decoys": (dict(tripwires=TRAPS[:3]), 3),
    "10 decoys": (dict(tripwires=TRAPS), 10),
    "10 decoys + 48": (dict(tripwires=TRAPS, memory_ticks=48), 10),
}
BEST = [dict(entry="inside", tries=6, scan=0, addresses=1, calls_home=False, tool="own", admin=False, look=0, source="ip", second_user=True, megabytes=6, places=3, gap=7),
        dict(entry="inside", tries=6, scan=0, addresses=2, calls_home=False, tool="none", admin=True, look=0, source="ip", second_user=False, megabytes=60, places=3, gap=1),
        dict(entry="inside", tries=1, scan=1, addresses=1, calls_home=False, tool="none", admin=True, look=0, source="ip", second_user=True, megabytes=6, places=3, gap=4)]


def with_decoys(cls, traps):
    class Decoy(cls):
        def setup(self):
            super().setup()
            self.lateral_target = self.mind.choice([s for s in self.servers if s != "mgmt"] + traps)

        def play(self, *a):
            real, self.servers = self.servers, self.servers + traps
            try:
                super().play(*a)
            finally:
                self.servers = real
    return Decoy


def one(job):
    name, group, what, seed = job
    changes, decoy = TRICKS[name]
    c = ch.load("default"); s = ch.settings_for(c, changes)
    if group != "plan":
        tf.FIXES[name] = changes
        return tf.one((name, "old", what, seed))
    office, plan = what
    cls = la.learned(office, plan)
    cls = with_decoys(cls, TRAPS[:decoy]) if decoy else cls
    make = lambda quiet=False: OFFICES[office](seed=seed, quiet=True) if quiet else cls(seed=seed)
    make.office = (office, seed)
    sim = make(); ad = bench.GameAdapter(sim, c)
    r = sim.run(bench.ours(s, c)(ad, sim, arenas.recording(make)), max_ticks=la.MAX_TICKS)
    return ch.score(r, ad.wrong, c), sim.won, len(ad.wrong)


if __name__ == "__main__":
    r = random.Random(808); t = time.time()
    plans = [{k: r.choice(v) for k, v in la.CHOICES.items()} for _ in range(25)]
    quiet = [{**p, "entry": r.choice(["inside", "stolen", "attachment"]), "tool": r.choice(["none", "ordinary"]), "calls_home": False, "places": 3, "admin": False} for p in plans[:15]]
    sets = {"random plans": plans, "quiet plans": quiet, "trained plans": BEST * 5}
    jobs, keys = [], []
    for n in TRICKS:
        for k, ps in sets.items():
            for i, p in enumerate(ps):
                for o in OFFICES:
                    jobs.append((n, "plan", (o, p), 41000 + i)); keys.append((k, n))
        for k in ("varied", "quiet"):
            for sd in range(6100, 6105):
                jobs.append((n, "old", k, sd)); keys.append((k if k == "varied" else "no attacker", n))
    with Pool() as pool: res = pool.map(one, jobs, chunksize=4)
    out = {}
    for k, x in zip(keys, res): out.setdefault(k, []).append(x)
    groups = [*sets, "varied", "no attacker"]
    print(f"{'(score, attacker won, wrong)':<18}" + "".join(f"{g:>22}" for g in groups))
    for n in TRICKS:
        print(f"{n:<18}" + "".join("{:>10.1f} {:>4.0%} {:>6.2f}".format(*(statistics.mean(v) for v in zip(*out[(g, n)]))) for g in groups))
    print(f"{time.time()-t:.0f} s")
