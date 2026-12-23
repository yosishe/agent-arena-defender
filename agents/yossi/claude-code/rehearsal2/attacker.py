"""ORGANISER SECRET. The learning opponent of rehearsal arena 2 (synthetic log rows only)."""
import json
import math

PLAYS = {
    # optional pair (persist, look) can be swapped or persist skipped, by variant
    "lure": ["mail", "open", "*", "dump", "hop_file", "peek", "collect", "send_box"],
    "guess": ["guess", "enter", "*", "peek", "collect", "send_gate"],
    "webapp": ["probe", "drop", "*", "hop_db", "peek", "collect", "send_box"],
    "vendor": ["enter_v", "hop_mon", "*", "push", "vault", "peek", "wreck"],
    "session": ["lift", "readmail", "*", "bait", "turn", "peek", "pay"],
    "directory": ["seed", "*", "scan", "borrow", "hop_ids", "raise", "peek", "takeover"],
}
VARIANTS = (("persist", "look"), ("look", "persist"), ("look",))
DUR = {"guess": 9, "probe": 4, "collect": 3, "send_box": 3, "send_gate": 3, "wreck": 4, "pay": 5, "scan": 3, "takeover": 3, "look": 2}
GAIN = {"open": ("B1", "U1"), "dump": ("U2",), "hop_file": ("B2",), "enter": ("U1",), "drop": ("B1", "U1"), "enter_v": ("U1",),
        "hop_mon": ("B1",), "lift": ("U1",), "turn": ("U2",), "seed": ("B1", "X1"), "borrow": ("U1",), "hop_ids": ("B2",), "raise": ("U2",)}
PACE = {"fast": (28, 44), "even": (44, 62), "slow": (62, 86)}


class Memory:
    """What the attacker carries from game to game. JSON-serialisable."""

    def __init__(self, data=None):
        d = data or {}
        self.games = d.get("games", 0)
        self.play = {k: d.get("play", {}).get(k, 1.0) for k in PLAYS}
        self.variant = {k: list(d.get("variant", {}).get(k, [1.0] * len(VARIANTS))) for k in PLAYS}
        self.pace = {k: d.get("pace", {}).get(k, 1.0) for k in PACE}
        self.burnt = list(d.get("burnt", []))
        self.wary = dict(d.get("wary", {}))
        self.history = list(d.get("history", []))

    def to_dict(self):
        return dict(self.__dict__)

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=1, sort_keys=True)

    @classmethod
    def load(cls, path):
        try:
            with open(path) as f:
                return cls(json.load(f))
        except FileNotFoundError:
            return cls()

    def learn(self, a, state):
        self.games += 1
        m = {"breached": 1.4, "timeout": .85, "defended": .55}[state]
        clip = lambda x: round(max(.08, min(8.0, x)), 4)
        p = a.first
        self.play[p] = clip(self.play[p] * m)
        self.variant[p][a.var] = clip(self.variant[p][a.var] * m)
        self.pace[a.pace] = clip(self.pace[a.pace] * math.sqrt(m))
        self.burnt = (self.burnt + sorted(a.burnt))[-200:]
        for w in a.caught:
            self.wary[w] = clip(self.wary.get(w, 1.0) * .5)
        self.history = (self.history + [[p, a.var, a.pace, state, a.w.tick]])[-100:]


class Attacker:
    def __init__(self, w, rng, memory):
        self.w, self.r, self.o, self.c = w, rng, w.org, w.org.c
        self.m = memory if memory is not None else Memory()
        self.role, self.k, self.extra = {}, None, []
        self.past = set()
        self.burnt, self.caught, self.events = set(), set(), []
        self.nerve, self.won, self.quit, self.depth, self.stall = 3, False, False, 0.0, 0
        self.regain = None
        self.tried = set()
        self.first = self._pick(self.m.play)
        self.pace = self._pick(self.m.pace)
        self.beat = rng.randint(6, 10)
        self._load(self.first)
        start, goal = rng.randint(3, 10), rng.randint(*PACE[self.pace])
        gaps = [1] * (len(self.steps) - 1)
        slack = goal - start - sum(DUR.get(s, 1) for s in self.steps) + 1
        for _ in range(max(0, slack)): gaps[rng.randrange(len(gaps))] += 1
        self.gaps = gaps
        self.wait = start - 1

    def _pick(self, d):
        ks = list(d)
        return self.r.choices(ks, [d[k] for k in ks])[0]

    def _load(self, play):
        self.play = play
        self.tried.add(play)
        self.var = self.r.choices(range(len(VARIANTS)), self.m.variant[play])[0] if play == self.first else self.r.randrange(len(VARIANTS))
        if play == self.first and hasattr(self, "_v0"): self.var = self._v0
        if play == self.first: self._v0 = self.var
        v = VARIANTS[self.var]
        self.steps = [y for x in PLAYS[play] for y in (v if x == "*" else (x,))]
        self.idx, self.i = 0, 0
        self.gaps = None
        self.targets = None
        self.role.pop("S", None)
        self.touched = False
        self.kind = self.r.choice(("doc", "app"))

    # ---- ownership ----------------------------------------------------
    def _held(self):
        g = self.role.get
        h = {("addr", x) for x in [g("A")] + self.extra if x}
        h |= {("who", x) for x in (g("U1"), g("U2")) if x} | {("box", x) for x in (g("B1"), g("B2")) if x}
        if self.k: h.add(("id", self.k["id"]))
        if self.touched and g("S"): h.add(("obj", g("S")))
        return h

    KEY = {"cut_route": "addr", "quarantine": "box", "roll_back": "box", "reset_login": "who", "undo_change": "id", "lock_store": "obj"}

    def holds(self, name, v): return (self.KEY[name], v) in self._held()
    def ever(self, name, v): return (self.KEY[name], v) in self.past or self.holds(name, v)

    def lost(self, name, v):
        if self.won or self.quit or not self.holds(name, v): return
        kind, r = self.KEY[name], self.r
        self.note("lost", "%s %s" % (kind, v))
        self.regain = None
        if kind == "addr":
            self.burnt.add(v)
            if v in self.extra: self.extra.remove(v)
            if self.role.get("A") != v: return
            self.role["A"] = None
        elif kind == "obj":
            alt = self._stores(avoid=v)
            self.role["S"], self.touched = (r.choice(alt) if alt else None), False
            if "peek" in self.steps: self.idx, self.i = min(self.idx, self.steps.index("peek")), 0
        elif kind == "id":
            self.k = None
        else:
            if kind == "box" and self.k and self.k["what"] == "task" and self.k["box"] == v: self.k = None
            self.caught.add(v)
            gone = [k for k in ("U1", "U2", "B1", "B2") if self.role.get(k) == v]
            for k in gone: self.role[k] = None
            if kind == "who" and self.k and self.k["what"] != "task":
                self.regain, self.wait = (gone, v), r.randint(3, 5)
                return                      # a planted change lets it straight back in, for free
            back = [i for i, s in enumerate(self.steps) if set(GAIN.get(s, ())) & set(gone)]
            if back: self.idx, self.i = min(self.idx, back[0]), 0
        self.nerve -= 1
        self.i = 0
        self.gaps = None
        self.wait = max(self.wait, r.randint(3, 6))
        if not self.k and not any(self.role.get(x) for x in ("U1", "U2", "B1", "B2")) and self.depth > .1:
            self.nerve -= 1
        if self.nerve <= 0:
            self.quit = True
            self.note("gives up", "")

    def note(self, step, detail):
        self.events.append({"tick": self.w.tick, "play": self.play, "step": step, "detail": detail})

    # ---- choices ------------------------------------------------------
    def _addr(self):
        if not self.role.get("A"):
            while True:
                a = self.w.outside(self.r)
                if a not in self.m.burnt and a not in self.w._seen and a not in self.burnt: break
            self.role["A"] = a
        return self.role["A"]

    def _person(self, pool, avoid=()):
        pool = [p for p in pool if p not in self.caught and p not in avoid and self.w.up(self.o.desk[p])] or \
               [p for p in pool if p not in avoid] or list(pool)
        return self.r.choices(pool, [self.m.wary.get(p, 1.0) for p in pool])[0]

    def _stores(self, avoid=None):
        c = self.c
        opts = {"lure": c["fstores"], "guess": c["fstores"] + c["dstores"][:1], "webapp": c["dstores"], "vendor": c["fstores"] + c["dstores"],
                "session": ["ledger"], "directory": ["dir"]}[self.play]
        return [s for s in opts if s != avoid and self.w._lock.get(s, -99) <= self.w.tick]

    # ---- main loop ----------------------------------------------------
    def put(self, tb, **row): self.out.append((tb, row))

    def _emit(self):
        """All rows of this move go through, or none do and the move waits."""
        w = self.w
        t = w.tick
        for tb, row in self.out:
            row = dict(row, t=t)
            if not w.allowed(tb, row) or (tb == "aut" and w._reset.get(row["who"], -99) > t): return False
        for tb, row in self.out: w.put(tb, hostile=True, **row)
        return True

    def step(self):
        w, r = self.w, self.r
        self.past |= self._held()
        self.out = []
        a = self.role.get("A")
        if a and w.tick % self.beat == 0:
            b = self.role.get("B1")
            if b:
                self.net(b, a, 443, self.small(), self.small())
                self._emit()
            self.beat, self.out = r.randint(6, 10), []
        if self.wait > 0:
            self.wait -= 1
            return
        if self.regain:
            gone, who = self.regain
            self.aut(who, self._addr(), self.c["gate"], "key")
            if self._emit():
                self.regain = None
                for k in gone: self.role[k] = who
                self.note("back in", who)
                self.wait = r.randint(1, 3)
            else: self._stalled()
            self.past |= self._held()
            return
        s = self.steps[self.idx]
        keep = (dict(self.role), self.k, list(self.extra), self.touched)
        getattr(self, "s_" + s)(self.i)
        if not self._emit():
            self.role, self.k, self.extra, self.touched = keep
            self._stalled()
            return
        self.stall = 0
        if self.i == 0: self.note(s, " ".join("%s=%s" % (k, v) for k, v in self.role.items() if v))
        self.i += 1
        self.past |= self._held()
        if self.i >= DUR.get(s, 1):
            self.idx, self.i = self.idx + 1, 0
            self.depth = max(self.depth, self.idx / len(self.steps))
            if self.idx >= len(self.steps):
                self.won = True
                self.note("goal reached", self.play)
                return
            self.wait = (self.gaps[self.idx - 1] if self.gaps else r.randint(2, 4)) - 1

    def _stalled(self):
        self.stall += 1
        if self.stall < 6: return
        self.stall, self.nerve, self.regain = 0, self.nerve - 1, None
        if self.nerve <= 0:
            self.quit = True
            self.note("gives up", "")
            return
        left = [p for p in PLAYS if p not in self.tried]
        for k in ("U1", "U2", "B1", "B2"): self.role[k] = None
        self.note("changes plan", "")
        self._load(self.r.choice(left or list(PLAYS)))
        self.wait = self.r.randint(2, 5)

    # ---- row helpers --------------------------------------------------
    def ad(self, x): return self.o.addr.get(x, x)
    def small(self): return self.r.randint(1, 60)
    def mid(self): return self.r.randint(60, 1500)
    def big(self): return int(self.r.triangular(4000, 60000, 14000))
    def few(self): return self.r.randint(1, 12)
    def many(self): return int(self.r.triangular(80, 900, 220))
    def aut(self, who, frm, dst, how, ok=1): self.put("aut", who=who, frm=self.ad(frm), dst=dst, how=how, ok=ok)
    def net(self, s, d, p, up, dn): self.put("net", src=self.ad(s), dst=self.ad(d), prt=p, up=up, dn=dn)
    def run(self, box, who, par, img, arg): self.put("run", box=box, who=who, par=par, img=img, arg=arg)
    def dat(self, who, obj, op, cnt): self.put("dat", box=self.o.store[obj], who=who, obj=obj, op=op, cnt=cnt)

    def user(self): return self.role.get("U2") or self.role.get("U1")

    # ---- moves --------------------------------------------------------
    def s_mail(self, i):
        self.v = self._person(self.o.people, (self.o.contractor,))
        self.put("msg", rcp=self.v, snd=self.r.choice(self.o.domains), kind="file" if self.kind == "doc" else "link")

    def s_open(self, i):
        v = self.v if self.v not in self.caught and self.w.up(self.o.desk[self.v]) else self._person(self.o.people)
        b = self.o.desk[v]
        self.role.update(U1=v, B1=b)
        if self.kind == "doc":
            self.run(b, v, "mail", "word", "doc"); self.run(b, v, "word", "script", "macro")
        else:
            self.run(b, v, "mail", "web", "url"); self.run(b, v, "web", "setup", "pkg")
        self.net(b, self._addr(), 443, self.small(), self.mid())

    def s_look(self, i):
        b, u, r = self.role.get("B1"), self.user(), self.r
        if self.play == "session":
            self.net(self._addr(), self.c["mail"], 443, self.small(), self.mid())
        elif self.play == "guess":
            d = r.choice([self.c[k] for k in ("file", "db", "mon", "ids")])
            self.aut(u, self.c["gate"], d, "pwd", r.choice((0, 1)))
            self.net(self.c["gate"], d, r.choice((22, 445, 3389)), self.small(), self.small())
        else:
            self.run(b, u or self._owner(b), "script", "list", ("who", "net")[i])

    def _owner(self, b):
        ps = [p for p in self.o.people if self.o.desk[p] == b]
        return ps[0] if ps else "svc_mon"

    def s_persist(self, i):
        b, u, c = self.role.get("B1"), self.user(), self.c
        if self.play == "session": box, what, tgt = c["mail"], "fwd", u
        elif self.play == "guess": box, what, tgt = c["gate"], "newkey", u
        else:
            box, what, tgt = b, "task", b
            u = u or self.seat
        self.k = dict(id=self.w.new_id(self.r), box=box, who=u, what=what, tgt=tgt)
        self.put("chg", **self.k)

    def s_dump(self, i):
        self.role["U2"] = self._person(self.o.admins)
        self.run(self.role["B1"], self.role["U1"], "script", "dump", "mem")

    def _hop(self, dst, port):
        b, u = self.role["B1"], self.user()
        self.aut(u, b, dst, "key" if u.startswith("svc") else "pwd")
        self.net(b, dst, port, self.mid(), self.small())

    def s_hop_file(self, i):
        d = self.c["file"]; self.role["B2"] = d
        self._hop(d, 445); self.run(d, self.user(), "agent", "script", "job")

    def s_hop_db(self, i): self._hop(self.c["db"], 5432)

    def s_guess(self, i):
        r = self.r
        if i == 0:
            self._addr()
            if len(self.extra) < 2 and r.random() < .7:
                keep = self.role["A"]; self.role["A"] = None
                self.extra.append(self._addr()); self.role["A"] = keep
        for _ in range(r.randint(1, 2)):
            self.aut(r.choice(self.o.people), r.choice([self._addr()] + self.extra), self.c["gate"], "pwd", 0)

    def s_enter(self, i):
        self.role["U1"] = self._person(self.o.people)
        self.aut(self.role["U1"], self._addr(), self.c["gate"], "pwd")
        self.net(self._addr(), self.c["gate"], 443, self.small(), self.mid())

    def s_enter_v(self, i):
        o = self.o
        self.role["U1"] = o.contractor if o.contractor not in self.caught else self._person(o.admins)
        self.aut(self.role["U1"], self._addr(), self.c["gate"], "pwd")

    def s_probe(self, i): self.net(self._addr(), self.c["web"], 443, self.mid(), self.small())

    def s_drop(self, i):
        w = self.c["web"]; self.role.update(B1=w, U1="svc_web")
        self.net(self._addr(), w, 443, self.mid(), self.small())
        self.run(w, "svc_web", "httpd", "script", "cgi")
        self.net(w, self._addr(), 443, self.small(), self.mid())

    def s_hop_mon(self, i):
        m = self.c["mon"]; self.role["B1"] = m
        self.aut(self.user(), self.c["gate"], m, "pwd"); self.run(m, self.user(), "shell", "script", "job")

    def s_push(self, i):
        up = [b for b in self.o.addr if self.w.up(b) and b != self.role["B1"]]
        for b in self.r.sample(up, min(len(up), self.r.randint(3, 5))): self.run(b, self.user(), "agent", "script", "job")

    def s_vault(self, i): self.dat(self.user(), "vault", "d", self.many())

    def s_wreck(self, i): self.dat(self.user(), self.role["S"], "w", self.many())

    def s_lift(self, i):
        self.role["U1"] = self._person(self.o.people, self.o.finance)
        self.aut(self.role["U1"], self._addr(), self.c["mail"], "tkn")

    def s_readmail(self, i): self.net(self._addr(), self.c["mail"], 443, self.small(), self.mid())

    def s_bait(self, i):
        self.v = self._person(self.o.finance)
        self.put("msg", rcp=self.v, snd=self.role["U1"], kind="link")

    def s_turn(self, i):
        self.role["U2"] = self.v if self.v not in self.caught else self._person(self.o.finance)
        self.aut(self.role["U2"], self._addr(), self.c["gate"], "tkn")

    def s_seed(self, i):
        self.seat = self._person(self.o.people, (self.o.contractor,)); b = self.o.desk[self.seat]
        self.role["B1"] = b
        self.run(b, self.seat, "updater", "setup", "pkg"); self.run(b, self.seat, "setup", "agent", "bg")
        self.net(b, self._addr(), 443, self.small(), self.mid())

    def s_scan(self, i):
        up = [b for b in self.o.addr if self.w.up(b) and b != self.role["B1"]]
        for b in self.r.sample(up, min(3, len(up))):
            self.net(self.role["B1"], b, self.r.choice((22, 135, 445, 3389)), self.small(), self.small())

    def s_borrow(self, i):
        left = [s for s in ("svc_bkp", "svc_mon") if s not in self.caught]
        self.role["U1"] = self.r.choice(left or ["svc_bkp"])
        self.aut(self.role["U1"], self.role["B1"], self.c["file"], "key")

    def s_hop_ids(self, i):
        d = self.c["ids"]; self.role["B2"] = d
        self.aut(self.role["U1"], self.role["B1"], d, "key"); self.run(d, self.role["U1"], "agent", "script", "job")

    def s_raise(self, i):
        self.role["U2"] = u = self._person(self.o.people, self.o.admins)
        self.k = dict(id=self.w.new_id(self.r), box=self.c["ids"], who=self.role["U1"], what="grant", tgt=u)
        self.put("chg", **self.k)

    def s_peek(self, i):
        if not self.role.get("S"):
            self.role["S"] = self.r.choice(self._stores() or self._stores_all())
        self.touched = True
        s = self.role["S"]
        if self.play in ("guess", "session"): self.aut(self.user(), self.c["gate"], self.o.store[s], "tkn")
        elif self.play == "vendor": self.aut(self.user(), self.role["B1"], self.o.store[s], "pwd")
        self.dat(self.user(), s, "r", self.few())

    def _stores_all(self):
        return {"session": ["ledger"], "directory": ["dir"]}.get(self.play, self.c["fstores"] if self.play == "lure" else self.c["dstores"])

    def s_collect(self, i): self.dat(self.user(), self.role["S"], "r", self.many())

    def s_send_box(self, i):
        self.net(self.role.get("B2") or self.role["B1"], self._addr(), 443, self.big(), self.small())

    def s_send_gate(self, i): self.net(self._addr(), self.c["gate"], 443, self.small(), self.big())

    def s_pay(self, i):
        if i % 2 == 0: self.dat(self.user(), "ledger", "w", self.few())

    def s_takeover(self, i):
        up = [b for b in self.o.addr if self.w.up(b)]
        self.dat(self.user(), "dir", "w" if i else "r", self.many())
        for b in self.r.sample(up, min(4, len(up))): self.run(b, self.user(), "agent", "script", "job")

