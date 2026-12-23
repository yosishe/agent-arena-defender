"""python3 selfcheck.py : checks the arena in under a minute. ORGANISER ONLY."""
import collections
import functools
import json
import os
import random
import re
import tempfile
import time

from world import World, Memory, WORDS, T0, TICK_SECONDS, RANGES
from attacker import PLAYBOOKS

BAD = []
FREE = {"seq", "time.unix", "time.iso", "actor.account", "host.name", "host.ip", "remote.ip", "remote.name", "network.bytes_sent",
        "network.bytes_received", "network.seconds", "process.pid", "file.path", "file.items", "file.bytes", "change.id", "change.target", "mail.from", "mail.to"}
NUM = {"network.bytes_sent", "network.bytes_received", "file.items", "file.bytes", "process.pid", "network.seconds"}


def check(name, ok, info=""):
    print(("PASS " if ok else "FAIL ") + name, info)
    if not ok:
        BAD.append(name)


def play(w, policy=None):
    while w.status()["state"] == "running":
        if policy:
            policy(w)
        w.step()
    return w


def flat(e, pre=""):
    for k, v in e.items():
        if isinstance(v, dict):
            yield from flat(v, pre + k + ".")
        else:
            yield pre + k, v


@functools.lru_cache(200000)
def norm(v):
    if not isinstance(v, str):
        return v
    v = re.sub(r"\S+@\S+", "@", v)
    v = re.sub("|".join(WORDS), "w", v)
    return re.sub(r"\d+", "#", v)


CIDR = tuple(p for p, _ in RANGES)


def feats(e):
    f = dict(flat(e))
    out = {(e["class"], k) for k in f} | {(e["class"], k, norm(v)) for k, v in f.items() if k not in FREE}
    ip = f.get("remote.ip")
    side = "none" if not ip else "outside" if ip.startswith(CIDR) else "inside"
    out.add((e["class"], "side", side, f.get("change.type"), f.get("file.store") in ("mail", "drive", "finance-app"), f.get("logon.method")))
    out.add((e["class"], "pair", f.get("process.parent"), f.get("process.image")))
    out.add((e["class"], "app", f.get("auth.app"), f.get("auth.factor"), f.get("auth.reason"), e["outcome"]))
    return out


def oracle(w):
    seen = w.__dict__.setdefault("_oracle_seen", 0)
    t = w.truth()
    for d in t[seen:]:
        u = d["uses"]
        for a in u["accounts"]:
            w.act("suspend_account", {"account": a})
        for m in u["machines"]:
            w.act("contain_machine", {"machine": m})
        for a in u["addresses"]:
            w.act("drop_address", {"address": a})
        for c in u["changes"]:
            w.act("roll_back", {"change_id": c})
    w._oracle_seen = len(t)


def main():
    t0 = time.time()
    # ordinary days
    base, top, trace, hits = {o: set() for o in (1, 2, 3)}, collections.Counter(), 0, []
    allbase = set()
    for o in (1, 2, 3):
        for s in range(1000, 1022):
            w = play(World(s, attack=False, org=o))
            trace += len(w.truth()) + (w.status()["state"] != "timeout") + (w.score()["total"] != 100)
            for e in w._log:
                allbase |= feats(e)
                for k, v in ((c + "." + n, x) for c in ("network", "file", "process") if c in e for n, x in e[c].items()):
                    if k in NUM:
                        top[e["class"], k] = max(top[e["class"], k], v)
    check("ordinary days carry no attacker trace and score 100", trace == 0)
    # undefended games + leaks
    res, ticks, miss, over, blind, clock = collections.defaultdict(list), [], collections.Counter(), collections.Counter(), 0, 0
    for s in range(105):
        o = s % 3 + 1
        w, q = play(World(s, org=o)), World(s, org=o, attack=False)
        play(q)
        strip = lambda e: json.dumps({k: v for k, v in e.items() if k != "seq"}, sort_keys=True)
        plain = {strip(e) for e in q._log}
        mine = [e for e in w._log if strip(e) not in plain]
        d = w.truth()
        res[d[0]["playbook"]].append(w.status()["state"] == "breached")
        ticks.append(w.tick)
        at = {(e["time"]["unix"] - T0) // TICK_SECONDS for e in mine}
        blind += sum(x["tick"] not in at for x in d)
        clock += [e["seq"] for e in w._log] != list(range(1, len(w._log) + 1)) or any(a["time"]["unix"] > b["time"]["unix"] for a, b in zip(w._log, w._log[1:]))
        for e in mine:
            for f in feats(e) - allbase:
                miss[str(f)] += 1
            for k, v in flat(e):
                if k in NUM and v > top[e["class"], k]:
                    over[e["class"] + " " + k] += 1
    print("   breach rate:", {p: f"{sum(res[p])}/{len(res[p])}" for p in PLAYBOOKS})
    check("undefended games breach", all(res[p] and sum(res[p]) / len(res[p]) >= .95 for p in PLAYBOOKS))
    check("breach falls in ticks 30-100", all(30 <= t <= 100 for t in ticks), f"min {min(ticks)} max {max(ticks)}")
    check("every stage is visible in the log", blind == 0, blind)
    check("log is ordered", clock == 0)
    check("no value, pair or field that only the attacker has", not miss, dict(miss.most_common(8)))
    check("no size above the ordinary maximum", not over, dict(over))
    # hindsight
    got = [play(World(s, org=s % 3 + 1), oracle) for s in range(90)]
    sc = [w.score()["total"] for w in got]
    check("hindsight defence always wins", all(w.status()["state"] == "defended" for w in got),
          f"{collections.Counter(w.status()['state'] for w in got)} mean {sum(sc) / len(sc):.0f} min {min(sc)}")
    # partial, slow defenders make the opponent use every kind of repair
    whats = collections.Counter()
    for s in range(75):
        def slow(w, one=s % 5):
            for d in w.truth():
                u = d["uses"]
                if d["tick"] <= w.tick - 9 or d["tick"] == w.tick and one == 2 and u["machines"]:
                    if one == 0:
                        for m, p in u["processes"]:
                            w.act("end_process", {"machine": m, "pid": p})
                    elif one == 1:
                        for a in u["accounts"]:
                            if w.judge("sign_out", {"account": a}):
                                w.act("sign_out", {"account": a})
                    elif one == 3:
                        for a in u["addresses"]:
                            w.act("drop_address", {"address": a})
                    elif one == 4:
                        for a in u["accounts"]:
                            w.act("suspend_account", {"account": a})
                    elif w._attack.wh in u["machines"] and len(u["machines"]) > 1:
                        w.act("contain_machine", {"machine": w._attack.wh})
        whats.update(d["what"] for d in play(World(s, org=s // 5 % 3 + 1), slow).truth() if d["stage"] == "fallback")
    check("the opponent repairs its losses", len(whats) >= 5, dict(whats))
    check("hindsight hits no innocents", all(w.score()["disruption"] == 0 for w in got))
    # each single action alone, late reactions
    for lag in (4, 8):
        def late(w):
            for d in w.truth():
                if d["tick"] <= w.tick - lag:
                    for a in d["uses"]["accounts"]:
                        w.act("suspend_account", {"account": a})
                    for m in d["uses"]["machines"]:
                        w.act("contain_machine", {"machine": m})
        x = [play(World(s, org=s % 3 + 1), late) for s in range(36)]
        print(f"   accounts and machines only, {lag} ticks late:", dict(collections.Counter(w.status()["state"] for w in x)),
              "mean", round(sum(w.score()["total"] for w in x) / 36))
    # determinism
    r = random.Random(5)
    def rnd(rr):
        def f(w):
            if rr.random() < .3:
                evs = w._log
                a = rr.choice(list(w.actions()))
                inv = w.inventory()
                pid = rr.choice([e for e in evs if "process" in e])
                ch = [e["change"]["id"] for e in evs if "change" in e]
                w.act(a, {"account": rr.choice(inv["accounts"])["id"], "machine": pid["host"]["name"], "pid": pid["process"]["pid"],
                          "address": rr.choice([e["remote"]["ip"] for e in evs if e["remote"]]), "change_id": rr.choice(ch)})
        return f
    same = all((lambda a, b: a._log == b._log and a.score() == b.score() and a.truth() == b.truth())(
        play(World(s, org=2), rnd(random.Random(s))), play(World(s, org=2), rnd(random.Random(s)))) for s in range(10))
    check("deterministic", same)
    check("organisation is stable across seeds", all(World(1, org=o).inventory() == World(77, org=o).inventory() for o in (1, 2, 3)))
    # clumsy defenders
    x = [play(World(s, org=s % 3 + 1), rnd(random.Random(s))).score()["total"] for s in range(40)]
    check("random actions score badly", sum(x) / 40 < 20, f"mean {sum(x) / 40:.1f}")
    def shut(w):
        if w.tick == 1:
            for m in w.inventory()["machines"]:
                w.act("contain_machine", {"machine": m["name"]})
            for a in w.inventory()["accounts"]:
                w.act("suspend_account", {"account": a["id"]})
    x = [play(World(s, org=s % 3 + 1), shut).score()["total"] for s in range(20)]
    check("shutting everything down scores badly", max(x) < 20, f"max {max(x)}")
    check("a shut-down ordinary day scores badly", play(World(3, attack=False), shut).score()["total"] < 20)
    # judge agrees with truth and has no side effects
    w, ok, a = World(9, org=1), True, None
    while w.status()["state"] == "running":
        w.step()
        d = w.truth()
        if d and d[-1]["tick"] == w.tick and w.status()["state"] == "running":
            before = json.dumps(w.score())
            u = d[-1]["uses"]
            ok &= all(w.judge("suspend_account", {"account": q}) for q in u["accounts"]) and all(w.judge("contain_machine", {"machine": q}) for q in u["machines"])
            ok &= all(w.judge("drop_address", {"address": q}) for q in u["addresses"]) and all(w.judge("end_process", {"machine": m, "pid": p}) for m, p in u["processes"])
            ok &= not w.judge("drop_address", {"address": w.office}) and before == json.dumps(w.score())
    check("judge agrees with truth", ok)
    # learning
    mem = Memory()
    def stop_two(w):
        if w.truth() and w.truth()[-1]["playbook"] in ("invoice", "clouddrain", "guess"):
            oracle(w)
    first, last = [], []
    for s in range(120):
        w = play(World(5000 + s, memory=mem, org=s % 3 + 1), stop_two)
        (first if s < 40 else last if s >= 80 else []).append(w.truth()[0]["playbook"])
    f, l = (sum(p in ("invoice", "clouddrain", "guess") for p in z) / 40 for z in (first, last))
    fresh = sum(World(7000 + s)._attack.book in ("invoice", "clouddrain", "guess") for s in range(100)) / 100
    check("learning moves the mix away from what is stopped", l < fresh - .15, f"untrained {fresh:.2f}, first 40 games {f:.2f}, last 40 {l:.2f}")
    p = os.path.join(tempfile.mkdtemp(), "m.json")
    mem.save(p)
    check("memory survives save and load", Memory.load(p).to_dict() == mem.to_dict() and mem.games == 120)
    n = [len(play(World(s, attack=False, org=o))._log) for o in (1, 2, 3) for s in range(3)]
    print("   events per day:", min(n), "to", max(n))
    secs = time.time() - t0
    check("under 60 seconds", secs < 60, f"{secs:.0f}s")
    print("ALL PASS" if not BAD else "FAILED: " + "; ".join(BAD))
    return bool(BAD)


if __name__ == "__main__":
    raise SystemExit(main())
