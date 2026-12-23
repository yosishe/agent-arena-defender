"""Rehearsal arena 2: a compact, fully synthetic network simulator (organiser code)."""
import random
from bisect import bisect_left

try:
    from .attacker import Attacker, Memory
except ImportError:
    from attacker import Attacker, Memory

TABLES = {
    "aut": ["t", "who", "frm", "dst", "how", "ok"],
    "net": ["t", "src", "dst", "prt", "up", "dn"],
    "run": ["t", "box", "who", "par", "img", "arg"],
    "dat": ["t", "box", "who", "obj", "op", "cnt"],
    "msg": ["t", "rcp", "snd", "kind"],
    "chg": ["t", "id", "box", "who", "what", "tgt"],
}
ACTIONS = {
    "cut_route": {"args": ["addr"], "effect": "Drop all traffic to and from one outside address, for the rest of the game."},
    "quarantine": {"args": ["box"], "effect": "Take a machine off the network for the rest of the game."},
    "roll_back": {"args": ["box"], "effect": "Restore a machine from its clean image: removes programs and tasks planted on it. It is offline for 5 ticks."},
    "reset_login": {"args": ["who"], "effect": "End all sessions of an account and change its secret. The owner cannot work for 5 ticks. Does not undo rows in chg."},
    "undo_change": {"args": ["id"], "effect": "Revert one configuration change listed in chg, by its id."},
    "lock_store": {"args": ["obj"], "effect": "Freeze a data store (no reads, writes or deletes) for 12 ticks."},
}
HARM = {"cut_route": 4, "quarantine": 12, "roll_back": 7, "reset_login": 5, "undo_change": 4, "lock_store": 6}
MAX_TICKS, HISTORY, MAX_PENDING, MAX_LIMIT = 110, 60, 4, 200
NETS = ["192.0.2.", "198.51.100.", "203.0.113."]
PORTS = [22, 80, 135, 443, 445, 3389, 5432]

ORGS = {
    1: dict(name="Alder Dental Supplies", base="10.21.", ws=6, web="shop", db="stock", file="attic", mail="post",
            ids="roster", bkp="cellar", mon="lantern", gate="porch",
            people="amit bella carl dora ezra fay gil hana".split(),
            fstores=["designs", "staff", "orders"], dstores=["clients", "ledger"], dom="alder"),
    2: dict(name="Brook Legal Clinic", base="10.48.", ws=5, web="intake", db="cases", file="shelf", mail="courier",
            ids="registry", bkp="archive", mon="warden", gate="lobby",
            people="ines jonah kira leo maya nir olga pavel rina saul tess".split(),
            fstores=["briefs", "evidence", "staff"], dstores=["parties", "ledger"], dom="brook"),
    3: dict(name="Cedar Field Robotics", base="10.77.", ws=6, web="portal", db="telemetry", file="depot", mail="relay",
            ids="keyring", bkp="silo", mon="tower", gate="bridge",
            people="uri vera walt xena yael zane abel bruna cyrus dalia elio frida gadi".split(),
            fstores=["firmware", "drawings", "staff", "trials"], dstores=["customers", "ledger"], dom="cedar"),
}
WORDS = "north blue quick prime metro delta lumen harbor stone maple orbit pixel".split()
TAILS = "print mail books cargo labs desk post works".split()


def outside(rng):
    k = rng.randrange(5)
    if k < 3:
        return NETS[k] + str(rng.randint(1, 254))
    return "198.%d.%d.%d" % (rng.choice((18, 19)), rng.randint(0, 255), rng.randint(1, 254))


# Volume samplers shared by everybody (kB, items)
def small(r): return r.randint(1, 60)
def mid(r): return r.randint(60, 1500)
def big(r): return int(r.triangular(4000, 60000, 14000))
def few(r): return r.randint(1, 12)
def many(r): return int(r.triangular(80, 900, 220))


class Org:
    def __init__(self, n):
        c = ORGS[n]
        r = random.Random("org-%d" % n)
        self.name, self.c = c["name"], c
        self.dom = c["dom"]
        b = c["base"]
        self.addr, self.role = {}, {}
        for i, k in enumerate(["gate", "web", "mail"]):
            self._add(c[k], b + "1.%d" % (10 + 7 * i), {"gate": "remote access", "web": "public website", "mail": "mail"}[k])
        for i, k in enumerate(["db", "file", "ids", "bkp", "mon"]):
            self._add(c[k], b + "2.%d" % (11 + 6 * i), {"db": "database", "file": "file server", "ids": "accounts directory",
                                                      "bkp": "backup", "mon": "monitoring and admin"}[k])
        self.ws = []
        for i in range(c["ws"]):
            n_ = "desk%d" % (i + 1)
            self.ws.append(n_)
            self._add(n_, b + "3.%d" % r.randint(20 + 30 * i, 45 + 30 * i), "workstation")
        self.byaddr = {v: k for k, v in self.addr.items()}
        self.net = {"front": b + "1.0/24", "servers": b + "2.0/24", "office": b + "3.0/24"}
        self.store = {s: c["file"] for s in c["fstores"]}
        self.store.update({s: c["db"] for s in c["dstores"]})
        self.store["vault"] = c["bkp"]
        self.store["dir"] = c["ids"]
        p = c["people"]
        self.people, self.desk, self.uses, self.home, self.job = p, {}, {}, {}, {}
        jobs = ["admin", "admin", "finance", "finance", "contractor"] + ["staff"] * 20
        for i, x in enumerate(p):
            self.job[x] = jobs[i]
            self.desk[x] = self.ws[i % len(self.ws)]
            self.home[x] = outside(r)
            own = r.sample(c["fstores"] + c["dstores"][:1], 2)
            if jobs[i] == "finance": own.append("ledger")
            if jobs[i] == "admin": own += ["dir", "vault"]
            self.uses[x] = own
        self.admins = [x for x in p if self.job[x] == "admin"]
        self.finance = [x for x in p if self.job[x] == "finance"]
        self.contractor = p[4]
        self.svcs = ["svc_web", "svc_bkp", "svc_mon"]
        self.domains = sorted({a + b_ + ".example" for a in WORDS for b_ in r.sample(TAILS, 3)})
        self.partners = [outside(r) for _ in range(4)]
        self.offsite = outside(r)
        self.agents = [outside(r) for _ in range(3)]

    def _add(self, n, a, role):
        self.addr[n], self.role[n] = a, role


class World:
    def __init__(self, seed, memory=None, attack=True, org=1):
        if org not in ORGS:
            raise ValueError("org must be 1, 2 or 3")
        self.org = Org(org)
        self.seed, self.attack, self.memory = seed, attack, memory
        self._r = random.Random("noise-%s-%s" % (seed, org))
        self._mix = random.Random("mix-%s-%s" % (seed, org))
        self._ar = random.Random("act-%s-%s" % (seed, org))
        self._rows = {k: [] for k in TABLES}
        self._ts = {k: [] for k in TABLES}
        self._hostile = {k: [] for k in TABLES}
        self._buf, self._later = [], {}
        self._cut, self._quar, self._off, self._reset, self._lock = set(), set(), {}, {}, {}
        self._undone, self._changes, self._seen = set(), {}, set()
        self._pend, self._log, self._harm = [], [], 0.0
        self._state, self._best = "running", 0.0
        self._ids = set()
        self._plan_noise()
        self._att = None
        for t in range(-HISTORY, 1):
            self.tick = t
            self._noise()
            self._flush()
        self.tick = 0
        if attack:
            self._att = Attacker(self, random.Random("att-%s-%s" % (seed, org)), memory)

    outside = staticmethod(outside)      # one shared source of outside addresses

    # ---- public -------------------------------------------------------
    def tables(self):
        return {k: list(v) for k, v in TABLES.items()}

    def query(self, table, since=0, where=None, limit=100, offset=0):
        if table not in TABLES:
            return {"rows": [], "total": 0, "error": "unknown table"}
        where = where or {}
        if any(k not in TABLES[table] for k in where):
            return {"rows": [], "total": 0, "error": "unknown column"}
        try:
            limit, offset = max(0, min(int(limit), MAX_LIMIT)), max(0, int(offset))
            lo = bisect_left(self._ts[table], since)
        except (TypeError, ValueError):
            return {"rows": [], "total": 0, "error": "bad number"}
        cond = [(k, str(v)) for k, v in where.items()]
        hit = [r for r in self._rows[table][lo:] if all(str(r[k]) == v for k, v in cond)]
        return {"rows": [dict(r) for r in hit[offset:offset + limit]], "total": len(hit)}

    def inventory(self):
        o = self.org
        return {
            "org": o.name,
            "machines": [{"name": n, "address": a, "role": o.role[n]} for n, a in o.addr.items()],
            "networks": dict(o.net),
            "people": [{"name": p, "job": o.job[p], "desk": o.desk[p], "stores": list(o.uses[p])} for p in o.people],
            "services": list(o.svcs),
            "stores": [{"name": s, "box": b} for s, b in o.store.items()],
        }

    def actions(self):
        return {k: {"args": list(v["args"]), "effect": v["effect"]} for k, v in ACTIONS.items()}

    def _parse(self, name, args):
        if name not in ACTIONS:
            return None, "unknown action"
        key = ACTIONS[name]["args"][0]
        if isinstance(args, (list, tuple)):
            args = {key: args[0]} if len(args) == 1 else {}
        if not isinstance(args, dict) or set(args) != {key}:
            return None, "expected exactly one argument: " + key
        v, o = str(args[key]), self.org
        if name == "cut_route" and v not in self._seen: return None, "not an outside address seen in the logs"
        if name in ("quarantine", "roll_back") and v not in o.addr: return None, "unknown machine"
        if name == "reset_login" and v not in o.people + o.svcs: return None, "unknown account"
        if name == "undo_change" and v not in self._changes: return None, "unknown change id"
        if name == "lock_store" and v not in o.store: return None, "unknown store"
        return v, None

    def act(self, name, args):
        if self._state != "running":
            return {"ok": False, "error": "game is over"}
        v, err = self._parse(name, args)
        if err is None and len(self._pend) >= MAX_PENDING:
            err = "too many actions waiting (max %d)" % MAX_PENDING
        if err is None and any(p[1:] == (name, v) for p in self._pend):
            err = "already waiting"
        if err is None and self._done(name, v):
            err = "already in effect"
        if err:
            return {"ok": False, "error": err}
        self._pend.append((self.tick + self._ar.randint(1, 2), name, v))
        return {"ok": True, "error": None}

    def _done(self, name, v):
        t = self.tick
        return {"cut_route": v in self._cut, "quarantine": v in self._quar, "undo_change": v in self._undone,
                "roll_back": v in self._quar or self._off.get(v, -99) > t,
                "reset_login": self._reset.get(v, -99) > t, "lock_store": self._lock.get(v, -99) > t}[name]

    def judge(self, name, args):
        v, err = self._parse(name, args)
        return bool(err is None and self._att and self._state == "running" and self._att.holds(name, v))

    def status(self):
        return {"state": self._state, "tick": self.tick, "max_ticks": MAX_TICKS}

    def truth(self):
        return [dict(e) for e in self._att.events] if self._att else []

    def score(self):
        s, early = self._state, 0.0
        if s == "running":      # a live score would tell the defender whether it guessed right
            return {"total": 0.0, "state": s, "note": "the score is worked out when the game ends"}
        if not self.attack:
            base = 100.0
        elif s == "defended":
            early = 1 - self._att.depth
            base = 70 + 30 * early
        elif s == "breached":
            base = 20.0 * self.tick / MAX_TICKS
        else:
            base = 50.0
        good = sum(1 for e in self._log if e["hit"])
        return {"total": round(max(0.0, min(100.0, base - self._harm)), 1), "state": s, "base": round(base, 1),
                "early": round(early, 2), "harm": round(self._harm, 1), "useful_actions": good,
                "wrong_actions": len(self._log) - good}

    def step(self):
        if self._state != "running":
            return self.status()
        self.tick += 1
        for p in [p for p in self._pend if p[0] <= self.tick]:
            self._pend.remove(p)
            self._land(p[1], p[2])
        self._noise()
        if self._att:
            self._att.step()
            if self._att.won: self._state = "breached"
            elif self._att.quit: self._state = "defended"
        self._flush()
        if self._state == "running" and self.tick >= MAX_TICKS:
            self._state = "timeout"
        if self._state != "running" and self._att and self.memory is not None:
            self.memory.learn(self._att, self._state)
        return self.status()

    # ---- effects ------------------------------------------------------
    def _land(self, name, v):
        t, a = self.tick, self._att
        used = bool(a and a.ever(name, v))
        self._harm += (1.0 if name in ("quarantine", "lock_store") else 0.5) if used else HARM[name]
        if not used and name in ("quarantine", "roll_back") and self.org.role[v] != "workstation":
            self._harm += 5
        self._log.append({"t": t, "name": name, "v": v, "hit": used})
        if name == "cut_route": self._cut.add(v)
        elif name == "quarantine": self._quar.add(v)
        elif name == "roll_back": self._off[v] = t + 5
        elif name == "reset_login": self._reset[v] = t + 5
        elif name == "undo_change": self._undone.add(v)
        else: self._lock[v] = t + 12
        if a: a.lost(name, v)

    def up(self, box):
        return box not in self._quar and self._off.get(box, -99) <= self.tick

    def allowed(self, tb, row):
        o = self.org
        for k in ("frm", "src", "dst", "box"):
            v = row.get(k)
            if v is None: continue
            if v in self._cut or not self.up(o.byaddr.get(v, v)): return False
        if tb != "msg" and tb != "aut" and self._reset.get(row.get("who"), -99) > self.tick: return False
        return not (tb == "dat" and self._lock.get(row["obj"], -99) > self.tick)

    # ---- row plumbing -------------------------------------------------
    def new_id(self, rng):
        while True:
            i = "c%04x" % rng.randrange(65536)
            if i not in self._ids:
                self._ids.add(i)
                return i

    def put(self, tb, hostile=False, **row):
        row = {k: self.tick if k == "t" else row[k] for k in TABLES[tb]}
        if self.allowed(tb, row):
            if tb == "aut" and self._reset.get(row["who"], -99) > self.tick: row["ok"] = 0
            self._buf.append((tb, row, hostile))

    def _flush(self):
        self._mix.shuffle(self._buf)
        for tb, row, h in self._buf:
            if h: self._hostile[tb].append(len(self._rows[tb]))
            self._rows[tb].append(row)
            self._ts[tb].append(self.tick)
            if tb == "chg": self._changes[row["id"]] = row
            for k in ("frm", "src", "dst"):
                v = row.get(k)
                if v and v[0].isdigit() and v not in self.org.byaddr: self._seen.add(v)
        self._buf = []

    # ---- ordinary life ------------------------------------------------
    def _aut(self, who, frm, dst, how, ok=1):
        self.put("aut", who=who, frm=self.org.addr.get(frm, frm), dst=dst, how=how, ok=ok)

    def _net(self, src, dst, prt, up, dn):
        a = self.org.addr
        self.put("net", src=a.get(src, src), dst=a.get(dst, dst), prt=prt, up=up, dn=dn)

    def _run(self, box, who, par, img, arg):
        self.put("run", box=box, who=who, par=par, img=img, arg=arg)

    def _dat(self, who, obj, op, cnt):
        self.put("dat", box=self.org.store[obj], who=who, obj=obj, op=op, cnt=cnt)

    def _chg(self, box, who, what, tgt):
        self.put("chg", id=self.new_id(self._r), box=box, who=who, what=what, tgt=tgt)

    def _msg(self, rcp, snd, kind):
        self.put("msg", rcp=rcp, snd=snd, kind=kind)

    def _at(self, t, fn, *a):
        self._later.setdefault(int(t), []).append((fn, a))

    def _plan_noise(self):
        r, o, c = self._r, self.org, self.org.c
        self.away = {p for p in o.people if r.random() < .3} | {o.contractor}
        self.beat = [(b, r.choice(o.agents), r.randint(5, 9), r.randint(0, 8), -99) for b in o.ws if r.random() < .6]
        for _ in range(r.randint(1, 2)):       # somebody installs a new app that calls home
            t, b = r.randint(-40, 80), r.choice(o.ws)
            who = r.choice([p for p in o.people if o.desk[p] == b])
            pt = r.choice((("web", "setup", "pkg"), ("updater", "setup", "pkg")))
            self._at(t, self._run, b, who, *pt)
            self._at(t + 1, self._run, b, who, "setup", "agent", "bg")
            self.beat.append((b, outside(r), r.randint(5, 10), r.randint(0, 8), t))
        for k, (lo, hi) in {"bkp": (24, 34), "mon": (14, 22)}.items():
            t = -HISTORY + r.randint(1, 20)
            while t < MAX_TICKS:
                self._at(t, self._backup if k == "bkp" else self._sweep)
                t += r.randint(lo, hi)
        for lo, hi, n in ((-HISTORY + 1, -5, r.randint(4, 6)), (1, MAX_TICKS - 8, r.randint(8, 11))):
            for s in r.sample(range(len(self.STORIES)), min(n, len(self.STORIES))):
                getattr(self, "_s_" + self.STORIES[s])(r.randint(lo, hi))

    def _backup(self):
        r, o, c, t = self._r, self.org, self.org.c, self.tick
        for i, s in enumerate(x for x in o.store if x != "vault"):
            b = o.store[s]
            self._at(t + 1 + i, self._aut, "svc_bkp", c["bkp"], b, "key")
            self._at(t + 1 + i, self._dat, "svc_bkp", s, "r", many(r))
            self._at(t + 1 + i, self._net, b, c["bkp"], 445, big(r), small(r))
        self._at(t + 2, self._dat, "svc_bkp", "vault", "w", many(r))
        if r.random() < .5: self._at(t + 4, self._dat, "svc_bkp", "vault", "d", many(r))
        self._at(t + 3, self._run, c["bkp"], "svc_bkp", "script", "pack", "zip")
        for i in range(r.randint(1, 3)):
            self._at(t + 8 + i, self._net, c["bkp"], o.offsite, 443, big(r), small(r))
        self._run(c["bkp"], "svc_bkp", "cron", "script", "job")

    def _sweep(self):
        r, o, c, t = self._r, self.org, self.org.c, self.tick
        self._run(c["mon"], "svc_mon", "cron", "script", "job")
        for b in o.addr:
            if b != c["mon"] and r.random() < .7:
                self._at(t + r.randint(0, 2), self._net, c["mon"], b, r.choice(PORTS), small(r), small(r))
                if r.random() < .3: self._at(t + r.randint(0, 2), self._aut, "svc_mon", c["mon"], b, "key", int(r.random() < .9))
                if r.random() < .3: self._at(t + r.randint(1, 3), self._run, b, "svc_mon", "agent", "script", "job")

    STORIES = ("forgot travel travel guessers guessers macro partner tidy contractor contractor joiner forward devscan deploy phone "
               "phone ledger rollout adminhop diag svcmanual lureclick keyrenew webpost remotebulk chain chain task grantself").split()

    def _who(self, *jobs):
        return self._r.choice([p for p in self.org.people if not jobs or self.org.job[p] in jobs])

    def _s_forgot(self, t):
        r, o, p = self._r, self.org, self._who()
        rem = r.random() < .6
        f, d = (r.choice((o.home[p], outside(r))), o.c["gate"]) if rem else (o.desk[p], o.c["file"])
        for i in range(r.randint(3, 8)): self._at(t + i // 2, self._aut, p, f, d, "pwd", 0)
        self._at(t + 5, self._aut, p, f, d, "pwd")

    def _s_travel(self, t):
        r, o, p, a = self._r, self.org, self._who(), outside(self._r)
        self._at(t, self._aut, p, a, o.c["gate"], r.choice(("pwd", "tkn")))
        for i in range(r.randint(2, 5)):
            s = r.choice(o.uses[p]); u = t + 2 + 3 * i
            self._at(u, self._net, a, o.c["gate"], 443, small(r), r.choice((mid, mid, big))(r))
            self._at(u, self._aut, p, o.c["gate"], o.store[s], "tkn")
            self._at(u, self._dat, p, s, r.choice("rrw"), few(r))

    def _s_guessers(self, t):
        r, o = self._r, self.org
        for a in [outside(r) for _ in range(r.randint(1, 3))]:
            for _ in range(r.randint(5, 14)):
                self._at(t + r.randint(0, 14), self._aut, r.choice(o.people), a, o.c["gate"], "pwd", 0)

    def _s_macro(self, t):
        r, p = self._r, self._who("finance", "staff"); b = self.org.desk[p]
        x = r.choice(("word", "sheet"))
        self._at(t, self._run, b, p, "mail", x, "doc")
        self._at(t, self._run, b, p, x, "script", "macro")
        self._at(t + 1, self._net, b, outside(r), 443, small(r), mid(r))

    def _s_partner(self, t):
        r, o, p = self._r, self.org, self._who("staff", "finance", "admin")
        s = r.choice(o.uses[p]); b = r.choice((o.desk[p], o.store[s]))
        a = r.choice(o.partners + [outside(r)] * 3)
        for i in range(r.randint(1, 3)): self._at(t + i, self._dat, p, s, "r", many(r))
        self._at(t + 2, self._run, b, p, "script", "pack", "zip")
        for i in range(r.randint(1, 3)): self._at(t + 3 + i, self._net, b, a, 443, big(r), small(r))

    def _s_tidy(self, t):
        r, o, p = self._r, self.org, self._who(); s = r.choice(o.uses[p])
        for i in range(r.randint(2, 4)): self._at(t + i, self._dat, p, s, r.choice("wwd"), many(r))

    def _s_contractor(self, t):
        r, o, p = self._r, self.org, self.org.contractor
        a = r.choice((o.home[p], outside(r))); m = o.c["mon"]
        if r.random() < .3: self._at(t - 1, self._aut, p, a, o.c["gate"], "pwd", 0)
        self._at(t, self._aut, p, a, o.c["gate"], "pwd")
        self._at(t + 2, self._aut, p, o.c["gate"], m, "pwd")
        self._at(t + 3, self._run, m, p, "shell", "script", "job")
        if r.random() < .6: self._at(t + 5, self._chg, m, p, "task", m)
        for b in r.sample(list(o.addr), r.randint(0, 4)):
            self._at(t + r.randint(6, 9), self._run, b, p, "agent", "script", "job")

    def _s_joiner(self, t):
        a, p, i = self._who("admin"), self._who(), self.org.c["ids"]
        self._at(t, self._aut, a, self.org.desk[a], i, "pwd")
        self._at(t + 1, self._chg, i, a, "grant", p)
        self._at(t + 2, self._chg, i, a, "newkey", p)

    def _s_forward(self, t):
        p = self._who(); self._at(t, self._chg, self.org.c["mail"], p, "fwd", p)

    def _s_devscan(self, t):
        r, o, p = self._r, self.org, self._who("admin", "staff")
        for b in r.sample(list(o.addr), r.randint(4, 9)):
            self._at(t + r.randint(0, 3), self._net, o.desk[p], b, r.choice(PORTS), small(r), small(r))
        self._at(t, self._run, o.desk[p], p, "script", "list", "net")

    def _s_deploy(self, t):
        r, o, w = self._r, self.org, self.org.c["web"]
        self._at(t, self._run, w, "svc_web", "httpd", "script", "cgi")
        self._at(t + 1, self._net, w, outside(r), 443, small(r), mid(r))
        self._at(t + 2, self._run, w, "svc_web", "script", "list", r.choice(("net", "who")))
        if r.random() < .5: self._at(t + 3, self._chg, w, r.choice(o.admins + ["svc_web"]), "task", w)

    def _s_phone(self, t):
        r, o, p, a = self._r, self.org, self._who(), outside(self._r); m = o.c["mail"]
        for i in range(r.randint(1, 4)):
            self._at(t + 4 * i, self._aut, p, a, m, "tkn")
            self._at(t + 4 * i, self._net, a, m, 443, small(r), mid(r))

    def _s_ledger(self, t):
        r, p = self._r, self._who("finance")
        self._at(t, self._dat, p, "ledger", "r", few(r))
        for i in range(r.randint(2, 5)): self._at(t + 1 + 2 * i, self._dat, p, "ledger", "w", few(r))

    def _s_rollout(self, t):
        r, o, p = self._r, self.org, self._who("admin")
        self._at(t, self._aut, p, o.desk[p], o.c["mon"], "pwd")
        self._at(t + 1, self._chg, o.c["mon"], p, "task", o.c["mon"])
        for b in o.addr:
            if r.random() < .8: self._at(t + r.randint(2, 4), self._run, b, p, "agent", "script", "job")

    def _s_adminhop(self, t):
        r, o, p = self._r, self.org, self._who("admin")
        f = r.choice(o.ws + [o.c["gate"], o.c["mon"]])
        for i, b in enumerate(r.sample(list(o.addr), r.randint(3, 6))):
            self._at(t + i, self._aut, p, f, b, r.choice(("pwd", "key")), int(r.random() < .85))
            self._at(t + i, self._run, b, p, "agent", "script", "job")

    def _s_diag(self, t):
        r, p = self._r, self._who(); b = r.choice((self.org.desk[p], self.org.c["file"], self.org.c["web"]))
        self._at(t, self._run, b, p, "script", "dump", "mem")
        self._at(t + 1, self._run, b, p, "script", "list", "who")
        if r.random() < .5: self._at(t + 3, self._chg, b, p, "task", b)

    def _s_svcmanual(self, t):
        r, o, p = self._r, self.org, self._who("admin")
        s = r.choice(("svc_bkp", "svc_web", "svc_mon"))
        for i in range(r.randint(1, 3)):
            d = r.choice([o.c[k] for k in ("file", "db", "ids")])
            self._at(t + i, self._aut, s, r.choice((o.desk[p], o.desk[p], o.c["web"])), d, "key", int(r.random() < .8))
            self._at(t + i + 1, self._run, d, s, "agent", "script", "job")
        self._at(t + 4, self._dat, s, r.choice(list(o.store)), "r", few(r))

    def _s_lureclick(self, t):
        r, o, p = self._r, self.org, self._who()
        self._at(t, self._msg, p, r.choice(o.domains), "link")
        self._at(t + 2, self._run, o.desk[p], p, "mail", "web", "url")
        self._at(t + 2, self._net, o.desk[p], outside(r), 443, small(r), mid(r))

    def _s_keyrenew(self, t):
        r, o, p = self._r, self.org, self._who()
        self._at(t, self._chg, r.choice((o.c["ids"], o.c["gate"])), p, "newkey", p)
        self._at(t + 2, self._aut, p, r.choice((o.home[p], outside(r))), o.c["gate"], "key")

    def _s_webpost(self, t):
        r, a = self._r, outside(self._r)
        for i in range(r.randint(3, 8)): self._at(t + i, self._net, a, self.org.c["web"], 443, mid(r), small(r))

    def _s_remotebulk(self, t):
        r, o, p = self._r, self.org, self._who(); a = r.choice((o.home[p], outside(r))); g = o.c["gate"]
        s = r.choice(o.uses[p])
        self._at(t, self._aut, p, a, g, "pwd")
        for i in range(r.randint(1, 3)):
            self._at(t + 2 + i, self._dat, p, s, "r", many(r))
            self._at(t + 3 + i, self._net, a, g, 443, small(r), big(r))

    def _s_chain(self, t):      # two or three odd but harmless things by one person in a row
        for i, s in enumerate(self._r.sample(("forgot", "travel", "keyrenew", "partner", "diag", "forward"), 2)):
            keep = self._who()
            old, self._who = self._who, lambda *j, k=keep: k
            getattr(self, "_s_" + s)(t + 6 * i)
            del self._who

    def _s_task(self, t):
        b = self._r.choice(list(self.org.addr)); p = self._who()
        self._at(t + 1, self._run, b, p, "shell", "script", "job")
        self._at(t + 2, self._chg, b, p, "task", b)

    def _s_grantself(self, t):
        r, s = self._r, self._r.choice(self.org.svcs + self.org.admins)
        self._at(t, self._aut, s, self.org.c["mon"], self.org.c["ids"], "key")
        self._at(t + 1, self._chg, self.org.c["ids"], s, "grant", self._who())
        self._at(t + 2, self._dat, s, "dir", "r", self._r.choice((few, many))(r))

    def _noise(self):
        r, o, c, t = self._r, self.org, self.org.c, self.tick
        for fn, a in self._later.pop(t, []): fn(*a)
        for p in o.people:
            if r.random() > .24: continue
            s, b = r.choice(o.uses[p]), o.desk[p]
            frm, how = (b, "tkn")
            if p in self.away:
                frm = c["gate"]
                if r.random() < .5: self._aut(p, o.home[p], c["gate"], r.choice(("pwd", "tkn", "key")), int(r.random() < .93))
                self._net(o.home[p], c["gate"], 443, small(r), mid(r))
            else:
                self._run(b, p, *r.choice((("shell", "word", "doc"), ("shell", "sheet", "doc"), ("shell", "web", "url"),
                                           ("mail", "web", "url"), ("mail", "word", "doc"), ("shell", "mail", "box"),
                                           ("shell", "chat", "url"), ("updater", "setup", "pkg"))))
                if r.random() < .3: self._aut(p, b, b, "pwd", int(r.random() < .92))
            if r.random() < .6: self._aut(p, frm, o.store[s], how, int(r.random() < .97))
            if r.random() < .5: self._net(frm, o.store[s], 5432 if o.store[s] == c["db"] else 445, small(r), mid(r))
            if r.random() < .6: self._dat(p, s, r.choice("rrrw"), few(r))
            if o.job[p] == "admin" and r.random() < .15:
                b2 = r.choice(list(o.addr))
                self._aut(p, frm, b2, "pwd"); self._run(b2, p, "shell", "script", "job")
        for _ in range(r.randint(1, 4)):
            self._net(outside(r), c["web"], r.choice((443, 443, 80)), r.choice((small, small, small, mid))(r), r.choice((small, mid))(r))
        for _ in range(r.randint(0, 3)):
            self._net(r.choice(o.ws), r.choice(o.partners + [outside(r)] * 4), 443, small(r), mid(r))
        for b, a, per, ph, st in self.beat:
            if t >= st and (t + ph + r.randint(-1, 1)) % per == 0: self._net(b, a, 443, small(r), small(r))
        if r.random() < .6:
            snd = r.choice(o.domains) if r.random() < .6 else r.choice(o.people)
            self._msg(r.choice(o.people), snd, r.choice(("none", "none", "link", "file")))
        if r.random() < .3:
            self._aut("svc_web", c["web"], c["db"], "key"); self._dat("svc_web", c["dstores"][0], "r", few(r))
            self._net(c["web"], c["db"], 5432, small(r), mid(r))
        if r.random() < .15: self._run(c["web"], "svc_web", "httpd", "script", "cgi")
        if r.random() < .03: self._s_task(t)
        if r.random() < .12: self._aut(r.choice(o.people), outside(r), c["gate"], "pwd", 0)
