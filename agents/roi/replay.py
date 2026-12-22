"""Replay games against one plan: what the attacker did, and what the defender saw and did."""
import sys, collections
import learning_attacker as la
from learning_attacker import arenas, bench, ch, OFFICES
from defender import Defender
PLAN = dict(entry="inside", tries=1, scan=0, addresses=1, calls_home=False, tool="none", admin=False, look=0, source="host", second_user=False, megabytes=6, places=3, gap=2)
def game(office, seed, extra, plan=PLAN, show=True):
    c = ch.load("default"); s = ch.settings_for(c, dict(link_clues=extra))
    make = lambda quiet=False: OFFICES[office](seed=seed, quiet=True) if quiet else la.learned(office, plan)(seed=seed)
    make.office = (office, seed); sim = make(); ad = bench.GameAdapter(sim, c)
    d = Defender(ad, s, None, recording=arenas.recording(make)); seen = {}
    def turn(x):
        d(x)
        for k, v in d.file.cases().items(): seen.setdefault(k, {}).update({n: seen.get(k, {}).get(n, x.tick) for n in v.signs})
    r = sim.run(turn, max_ticks=200)
    if show:
        print(f"\n== {office} seed {seed}: {'ATTACKER WON' if sim.won else 'stopped'} tick {sim.tick}, bad hosts {sorted(sim.bad_hosts)}")
        for e in sim.evil_events: print("  attack", {k: v for k, v in e.items() if v is not None})
        for x in d.decisions: print("  DEFENDER", x["tick"], x["action"], x["target"], "|", x["reason"][:120])
        bad = sim.bad_hosts | sim.bad_accounts | sim.attacker_ips
        for k, v in seen.items():
            if k[1] in bad: print("  signs on a guilty target:", k, v)
    return sim.won
if __name__ == "__main__":
    for o in OFFICES: game(o, 2001, True)
    for g in (1, 2, 4): print("gap", g, {o: sum(game(o, s, True, {**PLAN, "gap": g}, False) for s in range(10)) for o in OFFICES}, "won of 10")
