"""Compare changes to the defender: on learned attack plans, on the old games, and on days with no attacker."""
import random, statistics, sys, time
from multiprocessing import Pool
import learning_attacker as la
from learning_attacker import arenas, bench, ch, OFFICES
import settings as st

FIXES = {"before": dict(link_clues=False), "after": {}}

def one(job):
    name, group, what, seed = job
    c = ch.load("default"); s = ch.settings_for(c, FIXES[name])
    if group == "learned":
        office, plan = what
        make = lambda quiet=False: OFFICES[office](seed=seed, quiet=True) if quiet else la.learned(office, plan)(seed=seed)
        make.office = (office, seed)
        sim = make(); ad = bench.GameAdapter(sim, c)
        r = sim.run(bench.ours(s, c)(ad, sim, arenas.recording(make)), max_ticks=la.MAX_TICKS)
        return ch.score(r, ad.wrong, c), sim.won, len(ad.wrong)
    rows = [g for _, g in bench.run(bench.ours(s, c), c, [what], [seed])[what]]
    return statistics.mean(g["score"] for g in rows), 1 - statistics.mean(g["stopped"] for g in rows), statistics.mean(g["wrong"] for g in rows)

if __name__ == "__main__":
    r = random.Random(7)
    names = sys.argv[1].split(",") if len(sys.argv) > 1 else list(FIXES)
    plans = [{k: r.choice(v) for k, v in la.CHOICES.items()} for _ in range(30)]
    quiet = [{**p, "entry": r.choice(["inside", "stolen", "attachment"]), "tool": r.choice(["none", "ordinary"]), "calls_home": False, "places": 3, "admin": False} for p in plans[:20]]
    jobs = [(n, "learned", (o, p), 2000 + i) for n in names for i, p in enumerate(plans + quiet) for o in OFFICES]
    jobs += [(n, "old", k, s) for n in names for k in bench.KINDS for s in range(4)]
    t = time.time()
    with Pool() as pool: res = pool.map(one, jobs, chunksize=4)
    out = {}
    for (n, g, w, s), x in zip(jobs, res):
        key = ("quiet plans" if w[1] in quiet else "random plans") if g == "learned" else ("no attacker" if w == "quiet" else "old games")
        out.setdefault((n, key), []).append(x)
    print(f"{'':<18}" + "".join(f"{k:>27}" for k in ["random plans", "quiet plans", "old games", "no attacker"]) + "\n(score / attacker finished / wrong per game)")
    for n in names:
        print(f"{n:<18}" + "".join("{:>14.1f} {:>5.0%} {:>6.2f}".format(*(statistics.mean(v) for v in zip(*out[(n, k)]))) for k in ["random plans", "quiet plans", "old games", "no attacker"]))
    print(f"{time.time()-t:.0f} s")
