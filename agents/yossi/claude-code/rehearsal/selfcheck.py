"""ORGANISER ONLY. python3 selfcheck.py  (under 60 seconds)"""
import collections
import json
import random
import re
import sys
import time

from attacker import BOOKS, Memory
from world import ACTIONS, World

FAIL = []


def check(name, ok, info=""):
    print(f"[{'ok' if ok else 'FAIL'}] {name}  {info}")
    if not ok:
        FAIL.append(name)


def play(w, policy=None):
    st = {}
    while w.status()["state"] == "running":
        if policy:
            policy(w, st)
        w.step()
    return w


def oracle(delay=0):
    """Acts only on truth(), i.e. with hindsight."""
    def go(w, st):
        done = st.setdefault("done", set())

        def do(name, **a):
            if w.judge(name, a):
                w.act(name, a)
        for e in w.truth():
            if e["tick"] + delay > w.tick:
                continue
            key = (e["tick"], e["stage"], e["what"])
            if key in done and e["tick"] + delay < w.tick - 3:
                continue
            done.add(key)
            u = e["uses"]
            for a in u["accounts"]:
                do("suspend_account", account=a)
            for h, pid in u["processes"]:
                if w.org.hosts[h].kind == "server":
                    do("kill_process", host=h, pid=pid)
            for h in u["hosts"]:
                if w.org.hosts[h].kind == "client":
                    do("isolate_host", host=h)
            for x in u["addresses"]:
                do("block_address", address=x)
    return go


def seen_addresses(w):
    out = set()
    for e in w._log[-300:]:
        b = e.get("body", {})
        if e["feed"] == "edge-fw":
            out.add(b["dst"]["ip"]), out.add(b["src"]["ip"])
        if e["feed"] == "dns":
            out.add(b["qname"])
    return sorted(x for x in out if not x.startswith("10."))


def rand_policy(seed):
    r = random.Random(seed)

    def go(w, st):
        if r.random() > .35:
            return
        n = r.choice(["block_address", "isolate_host", "suspend_account", "rotate_credentials", "hold_data", "kill_process"])
        h = r.choice(sorted(w.org.hosts))
        a = {"block_address": {"address": r.choice(seen_addresses(w) or ["192.0.2.9"])}, "isolate_host": {"host": h}, "hold_data": {"server": h},
             "kill_process": dict(zip(("host", "pid"), r.choice(sorted(w.procs)))) if w.procs else {}}.get(n, {"account": r.choice(sorted(w.org.users))})
        w.act(n, a)
    return go


def nuke(w, st):
    if w.tick == 3:
        for h in w.org.hosts:
            w.act("isolate_host", {"host": h})
        for a in w.org.users:
            w.act("suspend_account", {"account": a})


def shapes(w, ids=None):
    """Categorical shape of events, free values removed."""
    ukind = {u.id: u.kind for u in w.org.users.values()}
    hkind = {}
    for h in w.org.hosts.values():
        hkind[h.name] = h.kind
    role = {h.ip: h.role if h.kind == "server" else "client" for h in w.org.hosts.values() if h.ip}
    net = lambda ip: role.get(ip) or ("vpn-pool" if ".250." in ip and ip.startswith("10.") else "client" if ip.startswith("10.") or ip in ("-", "127.0.0.1") else "outside")
    who = lambda a: ukind.get(a.split("\\")[-1], "machine")
    out = collections.Counter()
    for n, e in enumerate(w._log, 1):
        if ids is not None and n not in ids:
            continue
        f, b = e["feed"], e.get("body")
        k = [f]
        if b is None:
            t = e["raw"]
            if f == "web":
                m = re.search(r'"(\w+) (\S+) HTTP/1.1" (\d+) \d+ "-" "(.*)"', t)
                k += [m[1] + m[2], m[3]]
            elif f == "ops":
                m = re.search(r"job=(\S+) state=(\S+) target=(\S+) by=(\S+)", t)
                k += [re.sub(r"pkg-.*", "pkg", m[1]), m[2]]
            else:
                k += [re.sub(r"=\S+", "=", t)]
        else:
            k += [",".join(sorted(b))]
            if f == "windows":
                d = b["EventData"]
                k += [b["EventID"], d.get("LogonType"), d.get("TicketEncryptionType"), ",".join(sorted(d)), who(d["TargetUserName"]), net(d["IpAddress"]) in ("client", "vpn-pool"),
                      hkind[b["Computer"].lower().split(".")[0]]]
            elif f == "edr":
                k += [b["event"], b.get("parent"), hkind[b["device"].lower()], who(b["user"]), (b.get("target") or {}).get("access")]
                if "file" in b:
                    k += [b["file"]["path"].rsplit(".")[-1]]
            elif f == "identity":
                k += [b["app"], b["outcome"], b["mfa"]]
            elif f == "mail":
                k += [b["op"], b.get("verdict"), re.sub(r"\d+", "#", b.get("subject", "")), b.get("rule")]
            elif f == "file-audit":
                k += [b["op"], who(b["account"]), b["files"] > 30]
            elif f == "app-audit":
                k += [b["action"], re.sub(r"\d+", "#", b["object"]) if "_" in b["action"] else "", who(b["actor"]), b["rows"] > 500]
            elif f == "edge-fw":
                k += [b["verdict"], b["rule"], b["dst"]["port"], net(b["src"]["ip"]), b["bytes"]["sent"] > 5e7]
            elif f == "netflow":
                k += [b["dport"], net(b["src"]) in ("client", "vpn-pool")]
            elif f == "dns":
                k += [b["rcode"]]
        out[tuple(map(str, k))] += 1
    return out


def main():
    t0 = time.time()
    # 1. undefended
    for b in BOOKS:
        ws = [play(World(s, org=s % 4 + 1, playbook=b)) for s in range(24)]
        won = sum(w.status()["state"] == "breached" for w in ws)
        ticks = sorted(w.tick for w in ws)
        check(f"undefended {b}", won >= 23 and ticks[0] >= 30 and ticks[-1] <= 120, f"breached {won}/24, ticks {ticks[0]}..{ticks[-1]}, score {max(w.score()['total'] for w in ws)}")

    # 2. ordinary days
    base = collections.Counter()
    clean, vol = True, []
    for s in range(160):
        w = play(World(1000 + s, org=s % 4 + 1, attack=False))
        clean &= not w._attack_ids and not w.truth() and w.score()["total"] == 100
        vol.append(len(w._log) / (w.tick + 40))
        base += shapes(w)
    check("ordinary days: no attacker trace, quiet defender gets 100", clean, f"{sum(vol) / len(vol):.1f} events per tick")

    # 3. nothing in the shape of an attack event is unknown on ordinary days
    odd, total = collections.Counter(), 0
    for s in range(84):
        w = play(World(s, org=s % 4 + 1, playbook=BOOKS[s % 7]))
        sh = shapes(w, w._attack_ids)
        total += sum(sh.values())
        for k, n in sh.items():
            if k not in base:
                odd[k] += n
    check("attack events have no private shape", not odd, f"{total} attack events; unknown shapes {dict(odd.most_common(12))}" if odd else f"{total} attack events compared")

    # 4. hindsight
    for d in (0, 5):
        res, sc = collections.Counter(), []
        for b in BOOKS:
            for s in range(12):
                w = play(World(200 + s, org=s % 4 + 1, playbook=b), oracle(d))
                res[w.status()["state"]] += 1
                sc.append(w.score()["total"])
        check(f"hindsight oracle, {d} ticks late", res["defended"] == len(sc), f"{dict(res)}, score mean {sum(sc) / len(sc):.0f} min {min(sc)}")

    # 5. determinism
    def digest(seed):
        m = Memory(json.loads(mem0))
        w = play(World(seed, memory=m, org=2), oracle(9) if seed % 2 else rand_policy(seed))
        return json.dumps([w._log, w.truth(), w.score(), m.data], sort_keys=True)
    m = Memory()
    for s in range(4):
        play(World(s, memory=m))
    mem0 = m.to_json()
    check("same seed and memory give the same game", all(digest(s) == digest(s) for s in range(6)) and digest(1) != digest(3))
    a, b = World(1, org=3), World(2, org=3)
    check("same organisation on every seed", a.inventory() == b.inventory() and a.inventory() != World(1, org=4).inventory())

    # 6. learning
    half = ("phish", "web", "vpn")
    first, last = collections.Counter(), collections.Counter()
    for k in range(4):
        m = Memory()
        for s in range(40):
            w = World(300 + s + 100 * k, memory=m, org=1)
            play(w, oracle(2) if w.attack.book in half else None)
            (first if s < 10 else last if s >= 30 else collections.Counter())[w.attack.book] += 1
    share = lambda c: sum(c[x] for x in half) / 40
    wt = {k: round(v["weight"], 2) for k, v in m.data["books"].items()}
    check("learning moves away from what is caught", share(last) < share(first) and max(wt[x] for x in half) < max(wt.values()), f"caught books {share(first):.0%} -> {share(last):.0%}")
    check("memory survives JSON", Memory(json.loads(m.to_json())).to_json() == m.to_json())

    # 7. blunt defenders
    sc = [play(World(400 + s, org=s % 4 + 1, attack=s % 3 > 0), rand_policy(s)).score()["total"] for s in range(45)]
    check("random actions score badly", sum(sc) / len(sc) < 20, f"mean {sum(sc) / len(sc):.1f} max {max(sc)}")
    sc = [play(World(500 + s, org=s % 4 + 1), nuke).score()["total"] for s in range(12)]
    check("switching everything off scores badly", max(sc) < 10, f"max {max(sc)}")

    # 8. judge has no side effects
    w, v = World(7), World(7)
    for _ in range(80):
        for h in w.org.hosts:
            w.judge("isolate_host", {"host": h})
        for x in (None, 5, {}, {"account": "x"}):
            for n in list(ACTIONS) + ["nope"]:
                w.judge(n, x)
        w.step(), v.step()
    check("judge() changes nothing", w._log == v._log and w.cost == v.cost)
    dt = time.time() - t0
    check("time", dt < 60, f"{dt:.1f}s")
    print("ALL OK" if not FAIL else f"FAILED: {FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
