"""Which signs make the defender act on innocent people, on days with no attacker?"""
import collections
from learning_attacker import arenas, bench, ch
from defender import Defender
c = ch.load("default"); s = ch.load_settings("default"); n = collections.Counter(); games = 0
for a, make in arenas.games("quiet", range(4)):
    sim = make(); ad = bench.GameAdapter(sim, c); d = Defender(ad, s, None, recording=arenas.recording(make)); sim.run(d); games += 1
    for x in d.decisions: n[type(sim).__name__, x["action"], x["reason"][:110]] += 1
print(games); [print(v, *k) for k, v in n.most_common(25)]
