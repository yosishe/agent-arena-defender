"""Final comparison on games nobody tuned on: new plans and seeds, and Yosi's held-out offices."""
import random, statistics, sys, time
from multiprocessing import Pool
import learning_attacker as la, try_fixes as tf
from learning_attacker import bench, ch, OFFICES
tf.FIXES.clear(); tf.FIXES.update({"before": dict(link_clues=False), "after": {}})
def job(j):
    n, g, w, s = j
    if g != "heldout": return tf.one(j)
    from heldout.arenas import HOLDOUT2
    c = ch.load("default"); x = bench.play(lambda quiet=False: HOLDOUT2[w](s, quiet=quiet), bench.ours(ch.settings_for(c, tf.FIXES[n]), c), c)
    return x["score"], 1 - x["stopped"], x["wrong"]
if __name__ == "__main__":
    r = random.Random(90210); t = time.time()
    plans = [{k: r.choice(v) for k, v in la.CHOICES.items()} for _ in range(40)]
    sneaky = [{**p, "entry": r.choice(["inside", "stolen", "attachment"]), "tool": r.choice(["none", "ordinary"]), "calls_home": False, "places": 3, "admin": False} for p in plans[:25]]
    jobs = [(n, "learned", (o, p), 15000 + i) for n in tf.FIXES for i, p in enumerate(plans + sneaky) for o in OFFICES]
    jobs += [(n, "heldout", k, s) for n in tf.FIXES for k in ("k1", "k2", "k3", "k4") for s in range(500, 540)]
    jobs += [(n, "old", k, s) for n in tf.FIXES for k in ("varied", "quiet") for s in range(5050, 5058)]
    with Pool() as pool: res = pool.map(job, jobs, chunksize=4)
    out = {}
    for (n, g, w, s), x in zip(jobs, res):
        k = ("quiet plans" if w[1] in sneaky else "random plans") if g == "learned" else "held-out " + w if g == "heldout" else w
        out.setdefault(k, {}).setdefault(n, []).append(x)
    print(f"{'(score, attacker finished, wrong)':<34}" + "".join(f"{n:>22}" for n in tf.FIXES))
    for k, by in out.items():
        print(f"{k:<34}" + "".join("{:>10.1f} {:>4.0%} {:>6.2f}".format(*(statistics.mean(v) for v in zip(*by[n]))) for n in tf.FIXES))
    print(f"{time.time()-t:.0f} s")
