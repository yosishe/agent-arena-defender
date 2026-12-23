"""ORGANISER ONLY. The opponent of the arena: a state machine that writes synthetic log events."""
import json

PLAYBOOKS = ["invoice", "locker", "webdump", "guess", "supplier", "clouddrain", "devdrip"]


class Memory:
    def __init__(self, data=None):
        d = data or {}
        self.games = d.get("games", 0)
        self.stats = {p: dict(d.get("stats", {}).get(p, {"won": 0.0, "lost": 0.0})) for p in PLAYBOOKS}
        self.hurt = dict(d.get("hurt", {}))      # which defender actions broke something
        self.early = d.get("early", 0.0)         # how early it is usually caught (0 late .. 1 early)

    def to_dict(self):
        return {"games": self.games, "stats": self.stats, "hurt": self.hurt, "early": self.early}

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=1, sort_keys=True)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls(json.load(f))

    def weight(self, p):
        s = self.stats[p]
        return .03 + ((s["won"] + 1) / (s["won"] + s["lost"] + 2)) ** 2.5

    def record(self, atk, state):
        self.games += 1
        for s in self.stats.values():            # old lessons fade
            s["won"] *= .97
            s["lost"] *= .97
        for i, p in enumerate(atk.tried):
            last = i == len(atk.tried) - 1
            self.stats[p]["won" if last and state == "breached" else "lost"] += 1
        for k, v in atk.wounds.items():
            self.hurt[k] = round(self.hurt.get(k, 0) * .9 + v, 3)
        if atk.first_wound is not None:
            self.early = round(.8 * self.early + .2 * (1 - atk.first_wound), 3)


class Attack:
    # (stage, method, needs)   needs: "" nothing, h = working machine, c = cloud session
    PLANS = {
        "invoice": [("lure", "lure_link", ""), ("entry", "cloud_in", ""), ("collect", "read_mail", "c"), ("hide", "mail_rule", "c"),
                    ("reach", "finance_in", "c"), ("collect", "suppliers", "c"), ("prepare", "bank", "c"), ("persuade", "nudge", "c"), ("goal", "pay", "c")],
        "locker": [("lure", "lure_file", ""), ("entry", "open_file", ""), ("persist", "task", "h"), ("discover", "recon", "h"), ("credentials", "steal", "h"),
                   ("backup", "second", "h"), ("move", "to_files", "h"), ("weaken", "weaken", "h"), ("trial", "lock_few", "h"), ("goal", "lock_all", "h")],
        "webdump": [("probe", "probe", ""), ("entry", "web_in", ""), ("discover", "recon", "h"), ("credentials", "web_config", "h"), ("move", "to_db", "h"),
                    ("collect", "db_read", "h"), ("stage", "db_dump", "h"), ("send", "send", "h"), ("send", "send", "h"), ("goal", "send_last", "h")],
        "guess": [("guess", "spray", ""), ("guess", "spray", ""), ("entry", "vpn_in", ""), ("move", "desk_in", ""), ("discover", "recon", "h"),
                  ("credentials", "steal", "h"), ("persist", "make_admin", "h"), ("move", "to_directory", "h"), ("collect", "dir_copy", "h"), ("goal", "send_last", "h")],
        "supplier": [("entry", "supplier_in", ""), ("move", "supplier_tool", ""), ("discover", "recon", "h"), ("credentials", "steal_deploy", "h"),
                     ("prepare", "package", "h"), ("trial", "push_one", "h"), ("weaken", "exclude", "h"), ("spread", "push_many", "h"), ("goal", "halt", "h")],
        "clouddrain": [("lure", "lure_link", ""), ("entry", "grab_token", ""), ("reach", "token_in", ""), ("persist", "consent", "c"), ("discover", "drive_list", "c"),
                       ("collect", "drain", "c"), ("share", "link", "c"), ("collect", "drain", "c"), ("goal", "drain_last", "c")],
        "devdrip": [("entry", "package_run", ""), ("persist", "task", "h"), ("credentials", "keys", "h"), ("move", "to_app", "h"), ("discover", "recon", "h"),
                    ("send", "drip", "h"), ("send", "drip", "h"), ("send", "drip", "h"), ("goal", "drip_last", "h")],
    }
    CLOUD = {"invoice", "clouddrain"}

    def __init__(self, w, rng, mem):
        from world import SCRIPT_CMD, RECON, CARE
        self.SC, self.RC, self.CARE = SCRIPT_CMD, RECON, CARE
        self.w, self.r = w, rng
        self.diary, self.wounds, self.first_wound = [], {}, None
        self.won = self.done = False
        self.weights = {p: mem.weight(p) for p in PLAYBOOKS}
        tot = sum(mem.hurt.values()) or 1
        share = lambda *k: sum(mem.hurt.get(x, 0) for x in k) / tot if mem.games >= 2 else 0
        self.spare_addr = 2 + (rng.random() < .3 + share("drop_address"))
        self.spare_acct = 1 + (rng.random() < share("suspend_account", "sign_out"))
        self.want_second = rng.random() < .5 + share("contain_machine", "end_process")
        self.lives = 1 + (rng.random() < .3 + .3 * mem.early)
        self.evhosts, self.evacc, self.evaddr, self.evchg, self.evpid = set(), set(), set(), set(), set()
        self.tried, self.best = [], 0.0
        self._clear()
        self.book = None
        self._choose()
        n = len(self.PLANS[self.book])
        start = rng.randint(3, 16)
        lo = max(36, start + 4 * (n - 1))
        end = rng.randint(lo, max(lo, 90) if mem.early < .4 else 94)
        cuts = sorted(rng.uniform(.7, 1.3) for _ in range(n - 1))
        rng.shuffle(cuts)
        s = sum(cuts)
        self.gaps = [max(3, round((end - start) * c / s)) for c in cuts]
        self.next = start
        self.beat = 0

    # ------------------------------------------------------------ holdings
    def _clear(self):
        self.hosts, self.ident, self.addrs, self.changes = {}, {}, set(), {}
        self.addr = self.wh = self.wa = self.vic = None
        self.idx, self.token_only, self.relogin, self.fix = 0, False, 1, None

    def _feasible(self, p):
        w = self.w
        vics = self._victims(p)
        bad = lambda *k: any(w.srv[x] in w._cut for x in k)
        return bool(vics) and not {"webdump": lambda: bad("web", "database"), "supplier": lambda: bad("application", "vpn"), "guess": lambda: bad("vpn"),
                                   "devdrip": lambda: bad("application"), "locker": lambda: bad("files")}.get(p, lambda: False)()

    def _victims(self, p):
        w = self.w
        if p == "webdump":
            return [w.o["svc"]["web"]] if w.o["svc"]["web"] not in w._locked else []
        if p == "supplier":
            return [w.o["vendor"]] if w.o["vendor"] not in w._locked else []
        pool = w.by_job("Finance", "Accounts", "director") if p == "invoice" else w.by_job("developer", "IT") if p == "devdrip" else w.people
        need = p not in self.CLOUD or p == "clouddrain"
        return [q["id"] for q in pool if q["id"] not in w._locked and (not need or q["ws"] and q["ws"] not in w._cut) and q["id"] not in self.evacc]

    def _choose(self, keep=False):
        opts = [p for p in PLAYBOOKS if self._feasible(p)]
        if not opts:
            self.done = True
            return
        if not (keep and self.book in opts and self.r.random() < .45):
            self.book = self.r.choices(opts, [self.weights[p] for p in opts])[0]
        self.tried.append(self.book)
        self.vic = self.r.choice(self._victims(self.book))
        self.wa = self.vic
        self.addr = self.w._ip(self.r)

    def progress(self):
        return self.best

    def holds(self, name, key):
        if self.done or self.won:
            return False
        return {"sign_out": lambda: bool(self.ident.get(key, {}).get("session")), "suspend_account": lambda: key in self.ident,
                "contain_machine": lambda: key in self.hosts, "drop_address": lambda: key in self.addrs,
                "end_process": lambda: self.hosts.get(key[0], {}).get("pid") == key[1], "roll_back": lambda: key in self.changes.values()}[name]()

    def ever(self, name, key):
        return key in {"sign_out": self.evacc, "suspend_account": self.evacc, "contain_machine": self.evhosts, "drop_address": self.evaddr,
                       "end_process": self.evpid, "roll_back": self.evchg}[name]

    def hit(self, name, key, t):
        if not self.holds(name, key):
            return
        self.wounds[name] = self.wounds.get(name, 0) + 1
        if self.first_wound is None:
            self.first_wound = self.best
        if name == "sign_out":
            self.ident[key]["session"] = None
        elif name == "suspend_account":
            del self.ident[key]
        elif name == "contain_machine":
            del self.hosts[key]
        elif name == "drop_address":
            self.addrs.discard(key)
        elif name == "end_process":
            h = self.hosts[key[0]]
            h["pid"] = None
            if self.changes.get("task@" + key[0]) is None:
                del self.hosts[key[0]]
        elif name == "roll_back":
            for k, v in list(self.changes.items()):
                if v == key:
                    del self.changes[k]
                    if k.startswith("task@") and k[5:] in self.hosts and not self.hosts[k[5:]]["pid"]:
                        del self.hosts[k[5:]]

    # ------------------------------------------------------------ bookkeeping
    def note(self, stage, what, **uses):
        self.diary.append({"tick": self.t, "playbook": self.book, "stage": stage, "what": what,
                           "uses": {"accounts": sorted(self.ident), "machines": sorted(self.hosts), "addresses": sorted(self.addrs),
                                    "changes": sorted(self.changes.values()), "processes": [[m, h["pid"]] for m, h in sorted(self.hosts.items()) if h["pid"]]}})

    def own(self, a, session=None):
        self.ident[a] = {"session": session}
        self.evacc.add(a)

    def use(self, ip):
        self.addrs.add(ip)
        self.evaddr.add(ip)

    def plant(self, m, who, parent, image=None):
        im = image or self.r.choice(["powershell.exe", "wscript.exe", "rundll32.exe", "python.exe"])
        pid = self.r.randint(900, 29000)
        self.hosts[m] = {"pid": pid, "image": im, "who": who, "parent": parent}
        self.evhosts.add(m)
        self.evpid.add((m, pid))
        self.w._pids.add((m, pid))
        self.out.append(self.w.process(self.r, self.t, who, m, parent, im, self.SC[im], pid))
        self.wh = m
        self.use(self.addr)
        self.beacon(m)

    def beacon(self, m, sent=None):
        h = self.hosts[m]
        self.out.append(self.w.network(self.r, self.t, h["who"], m, self.addr, 443, sent or self.r.lognormvariate(8.5, .9), self.r.lognormvariate(9, 1.2), h["image"], h["pid"]))

    def alter(self, tag, kind, target, value=None, who=None):
        host = self.wh if self.book not in self.CLOUD else None
        e = self.w.change(self.r, self.t, who or self.wa, kind, target, host or self.addr, target if target in self.w.ipof else host, value)
        self.changes[tag] = e["change"]["id"]
        self.evchg.add(e["change"]["id"])
        if kind == "account_create":
            self.w._accounts.add(target)
        self.out.append(e)

    def run(self, key, m=None):
        im, c = key if isinstance(key, tuple) else self.CARE[key]
        self.out.append(self.w.process(self.r, self.t, self.wa, m or self.wh, self.r.choice(["cmd.exe", "powershell.exe"]), im, c))

    # ------------------------------------------------------------ main loop
    def advance(self, t):
        self.t, self.out = t, []
        if self.done or self.won:
            return []
        if self.hosts and self.addr in self.addrs:
            self.beat -= 1
            if self.beat <= 0:
                self.beat = self.r.randint(5, 8)
                m = self.wh if self.wh in self.hosts else sorted(self.hosts)[0]
                if self.hosts[m]["pid"]:
                    self.beacon(m)
        trouble = self._trouble()
        if trouble and self.fix != trouble:
            self.fix = trouble
            if trouble == "out":
                self._leave()
                return self.out
            self.next = max(self.next, t + self.r.randint(4, 7))
        if t < self.next:
            return self.out
        if self.fix == "wait":
            self.fix = None
            self._choose(keep=True)
            if self.done:
                return self.out
        elif self.fix:
            f, self.fix = self.fix, None
            self._repair(f)
            self.next = t + self.r.randint(3, 5)
            return self.out
        plan = self.PLANS[self.book]
        stage, fn, _ = plan[self.idx]
        gone = self.vic in self.w._locked or (self.book not in self.CLOUD and self.vic in self.w.staff and self.w.staff[self.vic]["ws"] in self.w._cut)
        what = False if plan[self.idx][2] == "" and self.idx and gone else getattr(self, fn)()
        if what is False:                      # nowhere to go: give up this way in
            self._leave()
            return self.out
        self.note(stage, what)
        self.idx += 1
        self.best = max(self.best, self.idx / len(plan))
        if self.idx == len(plan):
            self.won = True
        else:
            self.next = t + self.gaps[(self.idx - 1) % len(self.gaps)]
        return self.out

    def _leave(self):
        """Thrown out completely: try once more from a new start, or give up for good."""
        if self.lives <= 0:
            self.done = True
            return
        self.lives -= 1
        self._clear()
        self.fix = "wait"
        self.next = self.t + self.r.randint(8, 14)
        self.gaps = [self.r.randint(3, 6) for _ in range(12)]

    def _trouble(self):
        """What must be repaired before the next stage. None, 'out' or a repair name."""
        if self.fix == "wait" or self.idx == 0:
            return None
        plan = self.PLANS[self.book]
        if self.idx == 1 and not self.evaddr & {self.addr}:
            return None                        # only a message was sent so far
        need = plan[self.idx][2]
        if self.addr not in self.addrs:
            if need == "" and not self.ident and not self.hosts and self.book != "guess" and self.addr not in self.w._blocked:
                return None
            return "addr" if self.spare_addr > 0 and (self.ident or self.hosts or self.book == "guess" and self.idx < 3) else "out"
        if need == "":
            if self.book in ("clouddrain", "guess", "supplier") and self.idx >= {"clouddrain": 2, "guess": 3, "supplier": 1}[self.book] and not self.ident.get(self.vic, {}).get("session"):
                return "out"
            return None
        if self.book in self.CLOUD:
            if self.wa not in self.ident:
                return "out"
            if not self.ident[self.wa]["session"]:
                return "session" if self.relogin > 0 or "consent" in self.changes else "out"
        else:
            if not self.hosts:
                return "out"
            if self.wh not in self.hosts:
                return "host"
            if not self.hosts[self.wh]["pid"]:
                return "restart"
            if self.wa not in self.ident:
                return "acct" if self.spare_acct > 0 else "out"
        for tag, back in (("bank", "bank"), ("package", "package")):
            if any(f == back for _, f, _ in plan[:self.idx]) and tag not in self.changes:
                return "redo" if self.relogin > 0 else "out"
        return None

    def _repair(self, f):
        w, r = self.w, self.r
        if f == "addr":
            self.spare_addr -= 1
            self.addr = w._ip(r)
            self.use(self.addr)
            if self.book in self.CLOUD and self.wa in self.ident:
                self.ident[self.wa]["session"] = w.hexid(r)
                self.out.append(w.signin(r, self.t, self.wa, "mail", self.addr, "push", "browser", "unknown"))
            elif self.hosts:
                m = self.wh if self.wh in self.hosts else sorted(self.hosts)[0]
                if self.hosts[m]["pid"]:
                    self.beacon(m)
            elif self.ident:
                self.out.append(w.signin(r, self.t, self.wa, "vpn", self.addr, "password", "desktop", "unknown"))
            else:
                self.out.append(w.signin(r, self.t, r.choice(w.people)["id"], "vpn", self.addr, "password", "script", "unknown", "bad_password"))
            what = "moved to a new outside address"
        elif f == "session":
            if "consent" not in self.changes:
                self.relogin -= 1
            self.ident[self.wa]["session"] = w.hexid(r)
            self.out.append(w.signin(r, self.t, self.wa, "mail" if self.book == "invoice" else "drive", self.addr, "push" if "consent" not in self.changes else "token",
                                     "browser", "unknown"))
            what = "signed in again"
        elif f == "restart":
            h = self.hosts[self.wh]
            self.plant(self.wh, h["who"], "svchost.exe", h["image"])
            what = "tool restarted by its task"
        elif f == "acct":
            self.spare_acct -= 1
            self.run(r.choice(self.RC)) if self.wa else None
            self._steal([a["id"] for a in w._acc])
            what = "switched to another stolen account"
        elif f == "host":
            self.wh = sorted(self.hosts)[0]
            moves = [i for i, s in enumerate(self.PLANS[self.book][:self.idx]) if s[0] in ("move", "entry")]
            self.idx = max(2, moves[-1] if moves else 2)
            if self.PLANS[self.book][self.idx][2] == "":
                self.idx = next(i for i, s in enumerate(self.PLANS[self.book]) if s[2] == "h")
            self.beacon(self.wh) if self.hosts[self.wh]["pid"] else None
            what = "fell back to another machine"
        else:
            self.relogin -= 1
            self.idx = next(i for i, s in enumerate(self.PLANS[self.book]) if s[1] in ("bank", "package"))
            self.next = self.t
            what = "noticed that its change was undone"
        self.note("fallback", what)

    # ------------------------------------------------------------ stages
    def lure_link(self):
        self.out.append(self.w.mail(self.r, self.t, self.w.someone(self.r), self.vic, "inbound", None, self.r.randint(1, 2)))
        return f"message with a link to {self.vic}"

    def lure_file(self):
        self.out.append(self.w.mail(self.r, self.t, self.w.someone(self.r), self.vic, "inbound", self.r.choice(["docx", "xlsx", "zip"]), 0))
        return f"message with an attachment to {self.vic}"

    def cloud_in(self):
        w, r, s = self.w, self.r, self.w.hexid(self.r)
        if r.random() < .5:
            self.out.append(w.signin(r, self.t, self.vic, "mail", self.addr, "password", "browser", "unknown", "push_refused"))
        self.out.append(w.signin(r, self.t, self.vic, "mail", self.addr, r.choice(["push", "code"]), "browser", r.choice(["unknown", "unknown", "managed"])))
        self.own(self.vic, s)
        self.use(self.addr)
        return f"signed in as {self.vic}"

    def read_mail(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, "mail", "read", self.r.randint(25, 110), self.r.uniform(2e6, 2e7), None, self.addr))
        return "read the mailbox"

    def mail_rule(self):
        self.alter("rule", "mail_rule", self.wa, self.r.choice(["move to folder", "forward to " + self.w.someone(self.r)]))
        return "mail rule to hide replies"

    def finance_in(self):
        self.out.append(self.w.signin(self.r, self.t, self.wa, "finance-app", self.addr, "token", "browser", "unknown"))
        return "opened the finance app"

    def suppliers(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, "finance-app", "read", self.r.randint(8, 40), 3e6 * self.r.random() + 1e5, None, self.addr))
        return "read supplier records"

    def bank(self):
        self.sup = self.w.supplier(self.r)
        self.alter("bank", "supplier_bank_change", self.sup)
        return "changed supplier bank details"

    def nudge(self):
        self.out.append(self.w.mail(self.r, self.t, self.wa, self.r.choice([p["id"] for p in self.w.by_job("Finance", "Accounts", "director") if p["id"] != self.wa]), "internal", "pdf", 0))
        return "asked a colleague to hurry the payment"

    def pay(self):
        self.alter("pay", "payment_approve", self.sup)
        return "payment sent to the false account"

    def open_file(self):
        m = self.w.staff[self.vic]["ws"]
        self.own(self.vic)
        self.plant(m, self.vic, self.r.choice(["outlook.exe", "winword.exe", "excel.exe", "explorer.exe"]))
        return f"code runs on {m}"

    def task(self):
        self.alter("task@" + self.wh, "scheduled_task", self.wh)
        return "scheduled task keeps the tool alive"

    def recon(self):
        for c in self.r.sample(self.RC, self.r.randint(2, 3)):
            self.run(c)
        return "looked around"

    def _steal(self, pool):
        pool = [a for a in pool if a not in self.w._locked and a not in self.ident]
        if not pool:
            return None
        a = self.r.choice(sorted(pool))
        self.own(a)
        self.wa = a
        tgt = self.r.choice([m for m in self.w.servers if m not in self.w._cut] or [self.wh])
        self.out.append(self.w.logon(self.r, self.t, a, tgt, self.wh, self.r.choice(["share", "remote_desktop"])))
        return a

    def steal(self):
        a = self._steal([p["id"] for p in self.w.people[:2]] + [self.w.o["svc"]["backup"], self.w.o["svc"]["deploy"]])
        return f"took over {a}" if a else "kept the same account"

    def steal_deploy(self):
        a = self._steal([self.w.o["svc"]["deploy"], self.w.people[0]["id"], self.w.people[1]["id"]])
        return f"took over {a}" if a else "kept the same account"

    def keys(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, self.r.choice(self.w.o["stores"]), "read", self.r.randint(3, 25), 2e5, self.w.srv["files"], self.wh))
        return self.steal_deploy() + " with saved keys"

    def second(self):
        ws = [m["name"] for m in self.w._mach if m["role"] == "workstation" and m["name"] not in self.w._cut and m["name"] not in self.hosts]
        if not self.want_second or not ws:
            self.run(self.r.choice(self.RC))
            return "looked around again"
        m, old = self.r.choice(ws), self.wh
        self.out.append(self.w.logon(self.r, self.t, self.wa, m, old, "remote_desktop"))
        self.plant(m, self.wa, "svchost.exe")
        self.wh = old
        return f"second foothold on {m}"

    def _move(self, kinds, method="remote_desktop"):
        for k in kinds:
            m = self.w.srv[k]
            if m not in self.w._cut:
                old = self.wh
                self.out.append(self.w.logon(self.r, self.t, self.wa, m, old, method))
                if m not in self.hosts:
                    self.plant(m, self.wa, "svchost.exe")
                self.wh = m
                return f"moved from {old} to {m}"
        return False

    def to_files(self):
        return self._move(["files", "application", "database"])

    def to_db(self):
        return self._move(["database"], "service")

    def to_directory(self):
        return self._move(["directory", "files"])

    def to_app(self):
        return self._move(["application", "files"], "shell")

    def weaken(self):
        self.run("snap")
        if self.w.srv["backup"] not in self.w._cut:
            self.alter("backup", "backup_policy", self.w.srv["backup"], self.r.choice(["job paused", "retention 7 days"]))
        return "removed ways to recover"

    def lock_few(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, self.r.choice(self.w.o["stores"]), "rename", self.r.randint(40, 160), 2e7, self.wh, self.wh))
        return "locked a few files as a trial"

    def lock_all(self):
        for s in self.w.o["stores"]:
            self.out.append(self.w.file(self.r, self.t, self.wa, s, "rename", self.r.randint(400, 900), self.r.uniform(8e7, 2.6e8), self.wh, self.wh))
        return "all shared files locked"

    def probe(self):
        for ok in (False, self.r.random() < .5):
            self.out.append(self.w.network(self.r, self.t, self.vic, self.w.srv["web"], self.addr, 443, 4000, 2500 * self.r.random() + 900, "w3wp.exe",
                                           self.w.fixed_pid(self.w.srv["web"], "w3wp.exe"), True, ok))
        self.use(self.addr)
        return "tested the web site"

    def web_in(self):
        m = self.w.srv["web"]
        self.out.append(self.w.network(self.r, self.t, self.vic, m, self.addr, 443, 9000, 30000 * self.r.random() + 4000, "w3wp.exe", self.w.fixed_pid(m, "w3wp.exe"), True))
        self.own(self.vic)
        self.plant(m, self.vic, "w3wp.exe")
        return "code runs under the web site"

    def web_config(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, self.r.choice(self.w.o["stores"]), "read", self.r.randint(3, 12), 9e4, self.w.srv["files"], self.wh))
        return "read stored settings and passwords"

    def db_read(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, "main-db", "read", self.r.randint(900, 5000), self.r.uniform(5e6, 4e7), self.w.srv["database"], self.wh))
        return "large database read"

    def db_dump(self):
        self.run("dump")
        self.run("zip")
        return "database copied and packed"

    def send(self):
        self.beacon(self.wh, self.r.uniform(1.5e7, 9e7))
        return "part of the data sent out"

    def send_last(self):
        self.beacon(self.wh, self.r.uniform(8e7, 2.5e8))
        return "the data has left"

    def spray(self):
        if self.idx == 1 and self.r.random() < .5:
            self.addr = self.w._ip(self.r)
        for p in self.r.sample(self.w.people, self.r.randint(2, 3)):
            self.out.append(self.w.signin(self.r, self.t, p["id"], self.r.choice(["vpn", "mail"]), self.addr, "password", self.r.choice(["script", "browser"]), "unknown", "bad_password"))
        self.use(self.addr)
        return "tried common passwords"

    def vpn_in(self):
        s = self.w.hexid(self.r)
        self.own(self.vic, s)
        self.use(self.addr)
        self.out.append(self.w.signin(self.r, self.t, self.vic, "vpn", self.addr, "password", "desktop", self.r.choice(["unknown", "managed"])))
        return f"remote access as {self.vic}"

    def desk_in(self):
        m = self.w.staff[self.vic]["ws"]
        if m in self.w._cut or self.w.srv["vpn"] in self.w._cut:
            return False
        self.out.append(self.w.logon(self.r, self.t, self.vic, m, self.w.srv["vpn"], "remote_desktop"))
        self.plant(m, self.vic, "explorer.exe")
        return f"desktop session on {m}"

    def make_admin(self):
        n = self.w.new_account(self.r)
        self.alter("newacct", "account_create", n)
        self.alter("role", "role_grant", n, "domain admin")
        self.own(n)
        return f"new admin account {n}"

    def dir_copy(self):
        self.run("dirdump")
        return "copied the directory database"

    def supplier_in(self):
        s = self.w.hexid(self.r)
        self.own(self.vic, s)
        self.use(self.addr)
        self.out.append(self.w.signin(self.r, self.t, self.vic, "vpn", self.addr, "password", "desktop", "unknown"))
        return "remote access as the supplier"

    def supplier_tool(self):
        m = self.w.srv["application"]
        if m in self.w._cut or self.w.srv["vpn"] in self.w._cut:
            return False
        self.out.append(self.w.logon(self.r, self.t, self.vic, m, self.w.srv["vpn"], "remote_desktop"))
        self.plant(m, self.vic, "remotehelp.exe")
        return f"tool on {m}"

    def package(self):
        self.alter("package", "software_package", self.wh)
        return "false software package published"

    def _push(self, n):
        ws = [m["name"] for m in self.w._mach if m["role"] == "workstation" and m["name"] not in self.w._cut and m["name"] not in self.hosts]
        keep, got = self.wh, self.r.sample(ws, min(n, len(ws)))
        for m in got:
            self.out.append(self.w.logon(self.r, self.t, self.wa, m, keep, "service"))
            im, c = self.CARE["msi"]
            e = self.w.process(self.r, self.t, self.wa, m, "services.exe", im, c)
            self.out.append(e)
            pid = e["process"]["pid"]
            self.hosts[m] = {"pid": pid, "image": "rundll32.exe", "who": self.wa, "parent": "services.exe"}
            self.evhosts.add(m)
            self.evpid.add((m, pid))
        return got

    def push_one(self):
        return "trial install on " + ", ".join(self._push(1))

    def exclude(self):
        self.alter("exclude", "security_policy", self.wh, "exclusion added")
        return "protection weakened"

    def push_many(self):
        return "installed on " + ", ".join(self._push(self.r.randint(3, 5)))

    def halt(self):
        for m in sorted(self.hosts):
            self.out.append(self.w.change(self.r, self.t, self.wa, "service_stop", m, self.wh, m))
        return "services stopped everywhere"

    def grab_token(self):
        m = self.w.staff[self.vic]["ws"]
        self.own(self.vic, "stolen")
        self.plant(m, self.vic, "explorer.exe")
        return f"browser session copied from {m}"

    def token_in(self):
        s = self.w.hexid(self.r)
        self.ident[self.vic]["session"] = s
        self.out.append(self.w.signin(self.r, self.t, self.vic, "drive", self.addr, "token", "browser", self.r.choice(["unknown", "managed"])))
        return f"used the copied session of {self.vic}"

    def consent(self):
        self.alter("consent", "app_consent", self.wa, None)
        return "an app got lasting access"

    def drive_list(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, "drive", "read", self.r.randint(10, 40), 4e5, None, self.addr))
        return "looked through the drive"

    def drain(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, "drive", "read", self.r.randint(60, 260), self.r.uniform(3e7, 2e8), None, self.addr))
        return "downloaded part of the drive"

    def link(self):
        self.alter("link", "share_link", "drive", "anyone")
        return "public link made"

    def drain_last(self):
        self.out.append(self.w.file(self.r, self.t, self.wa, "drive", "read", self.r.randint(250, 500), self.r.uniform(2e8, 5e8), None, self.addr))
        return "the whole drive has been copied"

    def package_run(self):
        m = self.w.staff[self.vic]["ws"]
        self.own(self.vic)
        self.out.append(self.w.process(self.r, self.t, self.vic, m, "cmd.exe", *self.CARE["pkg"]))
        self.plant(m, self.vic, "node.exe", self.r.choice(["python.exe", "powershell.exe", "cmd.exe"]))
        return f"bad package ran on {m}"

    def drip(self):
        if self.w.srv["files"] in self.w._cut:
            return False
        self.out.append(self.w.file(self.r, self.t, self.wa, self.r.choice(self.w.o["stores"]), "read", self.r.randint(15, 60), 2e7, self.w.srv["files"], self.wh))
        self.beacon(self.wh, self.r.uniform(6e6, 3e7))
        return "a small part of the files sent out"

    def drip_last(self):
        if self.drip() is False:
            return False
        return "enough files have left"
