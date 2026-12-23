"""Organiser self-check. Run: python3 selfcheck.py"""
import collections, json, os, random, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from attacker import Memory, PLAYS
from world import World, TABLES

T0, FAIL = time.time(), []
def check(ok, text):
    print("%s  %s" % ("PASS" if ok else "FAIL", text))
    if not ok: FAIL.append(text)

def play(w, bot=None):
    while w.status()["state"] == "running":
        if bot: bot(w)
        w.step()
    return w

def only(p):
    m = Memory(); m.play = {k: float(k == p) for k in PLAYS}; return m

ARG = {"addr": "cut_route", "who": "reset_login", "box": "roll_back", "id": "undo_change", "obj": "lock_store"}
KEYS = {"cut_route": "addr", "reset_login": "who", "roll_back": "box", "quarantine": "box", "undo_change": "id", "lock_store": "obj"}
def oracle(start=0.0):
    def bot(w):
        if w._att.depth < start: return
        held = sorted(w._att._held(), key=lambda h: ("id", "who", "box", "addr", "obj").index(h[0]))
        for k, v in held:
            if w.judge(ARG[k], {k: v}) and w.act(ARG[k], {k: v})["ok"]: return
    return bot
def randbot(seed, p=.4):
    r = random.Random(seed)
    def bot(w):
        if r.random() > p: return
        o, n = w.org, r.choice(list(KEYS))
        pool = {"addr": sorted(w._seen), "who": o.people + o.svcs, "box": list(o.addr), "id": list(w._changes), "obj": list(o.store)}[KEYS[n]]
        if pool: w.act(n, {KEYS[n]: r.choice(pool)})
    return bot
def shutdown(w):
    for b in w.org.addr: w.act("quarantine", {"box": b})
def fuzz(seed):      # only correct actions, but in random order and with every action type
    r = random.Random(seed)
    def bot(w):
        o = w.org
        pool = {"addr": sorted(w._seen), "who": o.people + o.svcs, "box": list(o.addr), "id": list(w._changes), "obj": list(o.store)}
        good = [(n, k, v) for n, k in KEYS.items() for v in pool[k] if w.judge(n, {k: v})]
        if good and r.random() < .5:
            n, k, v = r.choice(good); w.act(n, {k: v})
    return bot
def newlogin(w):     # naive rule: distrust every login from an address not seen before
    old = w.__dict__.setdefault("_x_old", {r["frm"] for r in w._rows["aut"] if r["t"] <= 0 and r["ok"]})
    for r in w.query("aut", since=w.tick)["rows"]:
        if r["ok"] and r["frm"] in w._seen and r["frm"] not in old:
            old.add(r["frm"]); w.act("cut_route", {"addr": r["frm"]}); w.act("reset_login", {"who": r["who"]})
avg = lambda x: sum(x) / len(x)

# ordinary days: vocabulary and maxima, and no attacker
vocab, combo, top, ordinary = collections.defaultdict(set), collections.defaultdict(set), collections.Counter(), []
CAT = {"aut": ["who", "dst", "how", "ok"], "net": ["prt"], "run": ["box", "who", "par", "img", "arg"], "dat": ["box", "who", "obj", "op"],
       "msg": ["rcp", "snd", "kind"], "chg": ["box", "who", "what", "tgt"]}
SHAPE = {"aut": ["how", "ok"], "net": ["prt"], "run": ["par", "img", "arg"], "dat": ["obj", "op"], "msg": ["kind"], "chg": ["what", "box"]}
ADR, NUM = {"aut": ["frm"], "net": ["src", "dst"]}, {"net": ["up", "dn"], "dat": ["cnt"]}
def scan(w, rows, tb):
    for r in rows:
        for c in CAT[tb]: yield (w.org.name, tb, c, r[c])
        for c in ADR.get(tb, []):
            if r[c] in w.org.byaddr: yield (w.org.name, tb, c, r[c])
clean = True
for org in (1, 2, 3):
    for s in range(45):
        w = play(World(s, attack=False, org=org)); ordinary.append(w)
        clean &= not w.truth() and not any(w._hostile.values()) and w.score()["total"] == 100 and w.status()["state"] == "timeout"
        for tb in TABLES:
            vocab[0].update(scan(w, w._rows[tb], tb))
            combo[org, tb].update(tuple(r[c] for c in SHAPE[tb]) for r in w._rows[tb])
            for c in NUM.get(tb, []): top[c] = max(top[c], max(r[c] for r in w._rows[tb]))
check(clean, "ordinary days: no attacker trace, no breach, score 100 (%d games)" % len(ordinary))

# undefended
novel, ncombo, over, visible, sub = set(), set(), 0, True, True
ticks = []
base = []
for p in PLAYS:
    n = b = 0
    for org in (1, 2, 3):
        for s in range(12):
            w = play(World(1000 + s, memory=only(p), org=org)); n += 1
            st = w.status(); ok = st["state"] == "breached" and 25 <= st["tick"] <= 90
            b += ok; ticks.append(st["tick"]); base.append(w.score()["total"])
            for tb in TABLES:
                rows = [w._rows[tb][i] for i in w._hostile[tb]]
                novel |= set(scan(w, rows, tb)) - vocab[0]
                ncombo |= {(org, tb) + tuple(r[c] for c in SHAPE[tb]) for r in rows if tuple(r[c] for c in SHAPE[tb]) not in combo[org, tb]}
                over += sum(r[c] > top[c] for r in rows for c in NUM.get(tb, []))
            visible &= sum(map(len, w._hostile.values())) >= 8
            q = World(1000 + s, attack=False, org=org)
            while q.tick < st["tick"]: q.step()
            for tb in TABLES:
                h = set(w._hostile[tb]); key = lambda r: sorted((k, str(v)) for k, v in r.items() if k != "id")
                sub &= sorted(map(key, (r for i, r in enumerate(w._rows[tb]) if i not in h))) == sorted(map(key, q._rows[tb]))
    check(b / n >= .95, "undefended %-10s breaches %d/%d in ticks 25-90" % (p, b, n))
check(True, "breach ticks min %d / mean %.0f / max %d; undefended score mean %.1f" % (min(ticks), avg(ticks), max(ticks), avg(base)))
check(visible, "every attack leaves rows in the logs")
check(sub, "background is identical with and without the attacker")
check(not novel, "no attack row has a value never seen on ordinary days %s" % sorted(map(str, novel))[:6])
check(not ncombo, "no attack row has an unseen row shape %s" % sorted(map(str, ncombo))[:6])
check(not over, "attack volumes stay inside the ordinary range")

# hindsight
for start, need in ((0, 1.0), (.4, .9)):
    r = [play(World(2000 + s, memory=only(p), org=o), oracle(start)) for p in PLAYS for o in (1, 2, 3) for s in range(6)]
    win, sc = avg([w.status()["state"] == "defended" for w in r]), avg([w.score()["total"] for w in r])
    check(win >= need, "hindsight defender from depth %.1f wins %.0f%%, mean score %.1f" % (start, 100 * win, sc))
r = [play(World(2500 + s, memory=only(p), org=o), fuzz(s)) for p in PLAYS for o in (1, 2, 3) for s in range(8)]
win, sc = avg([w.status()["state"] == "defended" for w in r]), avg([w.score()["total"] for w in r])
check(win >= .85, "correct actions in random order win %.0f%%, mean score %.1f" % (100 * win, sc))
r = [play(World(2700 + s, org=1 + s % 3), newlogin) for s in range(60)]
sc = avg([w.score()["total"] for w in r])
check(sc < 50, "naive new-address rule: wins %.0f%%, mean score %.1f" % (100 * avg([w.status()["state"] == "defended" for w in r]), sc))
bad = [play(World(3000 + s, org=1 + s % 3), randbot(s)).score()["total"] for s in range(45)]
check(avg(bad) < 15, "random actions: mean score %.1f" % avg(bad))
off = [play(World(3000 + s, org=1 + s % 3), shutdown).score()["total"] for s in range(15)]
check(avg(off) < 5, "shutting everything down: mean score %.1f" % avg(off))
idle = [play(World(3000 + s, attack=False, org=1 + s % 3), randbot(s)).score()["total"] for s in range(15)]
check(avg(idle) < 30, "random actions on an ordinary day: mean score %.1f" % avg(idle))

# determinism and paging
def trace(s):
    w = play(World(s, org=2), randbot(s, .1)); return json.dumps([w._rows, w.truth(), w.score()])
check(all(trace(s) == trace(s) for s in range(6)), "same seed, same game")
w = World(5); 
for _ in range(20): w.step()
got, off_ = [], 0
while True:
    q = w.query("net", since=-60, limit=37, offset=off_)["rows"]
    if not q: break
    got += q; off_ += len(q); w.step()
check(got == w._rows["net"][:len(got)] and len(got) >= w._ts["net"].index(20), "paging never skips a row while the game runs")
before = json.dumps(w._rows); w.judge("reset_login", {"who": "amit"}); check(before == json.dumps(w._rows), "judge has no side effects")

# learning: a defender that always stops two playbooks
mem, first, stop = Memory(), None, ("lure", "webapp")
path = os.path.join(tempfile.mkdtemp(), "m.json")
seen = []
for g in range(60):
    w = World(5000 + g, memory=mem, org=1 + g % 3)
    seen.append(w._att.first)
    play(w, oracle() if w._att.first in stop else None)
    mem.save(path); mem = Memory.load(path)
a, z = sum(x in stop for x in seen[:15]) / 15, sum(x in stop for x in seen[-30:]) / 30
share = sum(mem.play[k] for k in stop) / sum(mem.play.values())
check(mem.games == 60 and share < .1 and z < .15, "learning: stopped playbooks go from 33%% weight to %.0f%% (played %.0f%% early, %.0f%% late)" % (100 * share, 100 * a, 100 * z))
sec = time.time() - T0
check(sec < 60, "time %.1f s" % sec)
print("ALL PASS" if not FAIL else "%d FAILED" % len(FAIL))
sys.exit(bool(FAIL))
