"""ORGANISER ONLY. The scripted attacker: playbooks, reactions, and memory between games."""
import json
import os
import random

from acts import BAD_PATHS, Acts
from org import domain, outside_ip, tool

BOOKS = ("phish", "vpn", "supplier", "insider", "spray", "web", "deploy")


def new_genome(r):
    return {"duration": round(r.uniform(38, 80), 1),   # ticks from first move to goal if nobody interferes
            "spares": r.choice((1, 1, 2)),             # extra outside addresses ready
            "redundancy": round(r.uniform(.2, .6), 2), # chance of planting a second way in
            "comeback": round(r.uniform(.15, .5), 2),  # chance of a fresh start from outside once evicted
            "harvest": r.choice(("memory", "tickets", "notes")),
            "recon_first": r.random() < .6,
            "recon": r.randint(1, 3),
            "beat": r.randint(2, 6),
            "decoy": round(r.uniform(0, .35), 2),
            "exit": r.choice(("target", "origin")),
            "chunks": r.randint(3, 6)}


class Memory:
    """What the attacker remembers between games. JSON-serialisable."""

    def __init__(self, data=None):
        self.data = data or {"games": 0, "books": {b: {"weight": 1.0, "tried": 0, "won": 0, "caught": 0, "genome": None} for b in BOOKS},
                             "burned": [], "hurt_by": {}, "history": []}

    @classmethod
    def load(cls, path):
        if path and os.path.exists(path):
            with open(path) as f:
                return cls(json.load(f))
        return cls()

    def save(self, path):
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=1, sort_keys=True)
        os.replace(tmp, path)

    def to_json(self):
        return json.dumps(self.data, sort_keys=True)

    def pick(self, r, but=None):
        names = [b for b in BOOKS if b != but]
        return r.choices(names, [self.data["books"][b]["weight"] for b in names])[0]

    def genome(self, book, r):
        g = self.data["books"][book]["genome"]
        return dict(g) if g else new_genome(r)

    def learn(self, s, seed=0):
        d = self.data
        d["games"] += 1
        r = random.Random(f"learn/{seed}/{d['games']}")
        b, g = d["books"][s["book"]], dict(s["genome"])
        b["tried"] += 1
        for k, n in s["hurt_by"].items():
            d["hurt_by"][k] = d["hurt_by"].get(k, 0) + n
        if s["result"] == "breached":
            b["won"] += 1
            b["weight"] = min(9.0, b["weight"] * 1.7)
            g["duration"] = max(28.0, g["duration"] * r.uniform(.88, 1.02))   # it worked: same again, slightly bolder
        else:
            b["caught"] += 1
            b["weight"] = max(.08, b["weight"] * (.4 if s["result"] == "defended" else .7))
            for o in BOOKS:
                if o != s["book"]:
                    d["books"][o]["weight"] = min(9.0, d["books"][o]["weight"] * 1.06)
            fresh = new_genome(r)
            for k in r.sample(sorted(fresh), 4):
                g[k] = fresh[k]
            early = s["progress"] < .5
            g["duration"] = min(88.0, max(28.0, g["duration"] * (r.uniform(1.05, 1.35) if early else r.uniform(.7, .95))))
            top = max(s["hurt_by"], key=lambda k: (s["hurt_by"][k], k)) if s["hurt_by"] else ""
            if top == "block_address":
                g["spares"] = min(3, g["spares"] + 1)
            elif top in ("isolate_host", "kill_process"):
                g["redundancy"] = min(.9, g["redundancy"] + .2)
            elif top in ("suspend_account", "rotate_credentials"):
                g["harvest"] = r.choice([h for h in ("memory", "tickets", "notes") if h != g["harvest"]])
                g["comeback"] = min(.8, g["comeback"] + .15)
        g["duration"] = round(g["duration"], 1)
        b["genome"] = g
        d["burned"] = (d["burned"] + s["used"])[-300:]
        d["history"] = (d["history"] + [{"game": d["games"], "book": s["book"], "result": s["result"], "progress": s["progress"], "ticks": s["ticks"]}])[-200:]


class Foothold:
    def __init__(s, kind, **k):
        s.kind, s.host, s.acct, s.pid, s.image, s.dom, s.ip, s.lives, s.beat_at, s.ver = kind, None, None, None, None, None, None, 1, 0, 0
        s.__dict__.update(k)


class Attack:
    def __init__(s, w, memory, r, playbook=None):
        s.w, s.o, s.r, s.mem = w, w.org, r, memory
        s.do = Acts(w)
        s.book = playbook or memory.pick(r)
        if s.book not in BOOKS:
            raise ValueError("unknown playbook")
        s.g = memory.genome(s.book, r)
        s.story, s.hurt, s.used = [], {}, []
        s.fhs, s.creds, s.pids = [], {}, set()
        s.moved = {}            # server -> account used there
        s.won = s.gone = False
        s.gone_at = None
        s.progress = 0.0
        s.comebacks = 1 if r.random() < s.g["comeback"] else 0
        s.vpn_try, s.harvests = 1, 2
        s.launch(s.book, r.randint(5, 16))

    # ------------------------------------------------------------ set-up
    def launch(s, book, wait):
        r = s.r
        s.now_book = book
        s.fhs, s.moved = [], {}
        s.ua = r.choice(s.uas())
        s.spares = s.g["spares"]
        s.fresh_address()
        s.targets = [s.o.srv["files"], s.o.srv["database"]]
        r.shuffle(s.targets)
        s.server = s.targets[0]
        s.victim = s.insider = None
        s.idx = s.rep = 0
        s.wait = wait
        s.attempts = 0
        s.plan = s.make_plan(book)
        s.scale()

    def uas(s):
        from world import AGENTS
        return AGENTS

    def scale(s):
        """Spread the plan over the chosen duration."""
        total = sum(n * g for _, _, n, g in s.plan)
        k = s.g["duration"] / total
        s.gaps = [g * k for _, _, _, g in s.plan]
        s.debt = 0.0

    def make_plan(s, book):
        g, c = s.g, s.g["chunks"]
        recon = ("reconnaissance", s.recon, g["recon"], 2)
        harvest = ("credentials", s.harvest, 1, 3)
        mid = [recon, harvest] if g["recon_first"] else [harvest, recon]
        second = [("persistence", s.second_way, 1, 2)] if s.r.random() < g["redundancy"] else []
        steal = [("movement", s.move, 1, 3), ("collection", s.collect, 3, 2), ("staging", s.stage, 1, 2), ("goal: data theft", s.exfil, c, 1.5)]
        wreck = [("movement", s.move, 1, 3), ("backup removal", s.kill_backups, 2, 2), ("goal: encryption", s.encrypt, c, 1.2)]
        if book == "phish":
            return [("delivery", s.send_lure, 1, 4), ("foothold", s.open_lure, 1, 3)] + mid + second + (steal if s.r.random() < .75 else wreck)
        if book == "vpn":
            return [("access", s.vpn_entry, 1, 4)] + mid + second + steal
        if book == "supplier":
            return [("access", s.supplier_entry, 1, 3), ("foothold", s.supplier_package, 1, 3)] + mid + second + steal
        if book == "insider":
            return [("access", s.insider_entry, 1, 2), ("reconnaissance", s.insider_browse, 3, 2), ("collection", s.insider_collect, 4, 2),
                    ("staging", s.stage, 1, 2), ("goal: data theft", s.exfil, c, 1.5)]
        if book == "spray":
            return [("password guessing", s.spray, 9, 1.2), ("access", s.cloud_entry, 1, 3), ("mailbox reading", s.read_mail, 3, 2),
                    ("persistence", s.hide_rule, 1, 2), ("deception", s.ask_finance, 1, 5), ("deception", s.bank_change, 1, 4), ("goal: payment fraud", s.pay, 1, 1)]
        if book == "web":
            return [("probing", s.probe, 3, 1.5), ("foothold", s.web_shell, 1, 3)] + mid + second + (wreck if s.r.random() < .7 else steal)
        return [("foothold", s.trojan_tool, 1, 3), harvest, recon] + second + [("movement", s.to_mgmt, 1, 3), ("distribution", s.push, 3, 2),
                ("backup removal", s.kill_backups, 1, 2), ("goal: encryption", s.encrypt, c, 1.2)]

    def fresh_address(s):
        burned = set(s.mem.data["burned"])
        while True:
            dom = domain(s.r)
            if dom not in burned and dom not in s.w.dns:
                break
        while True:
            ip = outside_ip(s.r, s.w.taken)
            if ip not in burned:
                break
        s.w.taken.add(ip)
        s.w.dns[dom] = ip
        s.dom, s.addr = dom, ip
        s.used += [dom, ip]

    # ------------------------------------------------------------ truth
    def tell(s, stage, text, hosts=(), accts=(), addrs=()):
        live = [f for f in s.fhs if s.trouble(f) is None]
        uses = {"hosts": sorted({*hosts, *(f.host for f in live if f.host)}), "accounts": sorted({*accts, *(a for a in s.creds if s.valid(a)), *(f.acct for f in live if f.kind != "implant")}),
                "addresses": sorted({*addrs, *(f.dom for f in live if f.dom), *(f.ip for f in live if f.kind in ("vpn", "cloud"))}),
                "processes": sorted([f.host, f.pid] for f in live if f.pid)}
        s.story.append({"tick": s.w.tick, "playbook": s.now_book, "stage": stage, "what": text, "uses": uses})

    def owns(s, kind, t):
        if s.gone or s.won:
            return False
        if kind == "address":
            return t in (s.dom, s.addr) and s.started() or any(t in (f.dom, f.ip) or t == s.w.dns.get(f.dom) for f in s.fhs)
        if kind == "host":
            return any(f.host == t for f in s.fhs) or (t in s.moved and s.valid(s.moved[t]))
        if kind == "account":
            return s.valid(t) or any(f.acct == t and f.kind != "implant" for f in s.fhs)
        if kind == "process":
            return t in s.pids
        if kind == "data":
            return bool(s.fhs) and (t == s.server or t in s.moved) and s.idx >= len(s.plan) * .35
        return False

    def started(s):
        return s.idx > 0 or s.rep > 0

    def noticed(s, action, just):
        if just and action != "release":
            s.hurt[action] = s.hurt.get(action, 0) + 1

    def summary(s, state):
        return {"book": s.book, "genome": s.g, "result": state, "progress": round(s.progress, 2), "hurt_by": s.hurt, "used": s.used, "ticks": s.w.tick}

    # ------------------------------------------------------------ what still works
    def valid(s, a):
        return a in s.creds and a not in s.w.suspended and s.creds[a] == s.w.cred_ver.get(a, 0)

    def take(s, a):
        s.creds[a] = s.w.cred_ver.get(a, 0)

    def blocked(s, *x):
        return any(i in s.w.blocked for i in x if i)

    def trouble(s, f):
        w = s.w
        if f.host and f.host in w.isolated:
            return "host"
        if f.kind == "implant":
            if (f.host, f.pid) not in w.procs:
                return "process"
            return "address" if s.blocked(f.dom, w.dns[f.dom]) else None
        if f.kind == "console":
            return "account" if f.acct in w.suspended else None
        if not s.valid(f.acct):
            return "account"
        if f.kind == "vpn" and s.o.srv["vpn"] in w.isolated:
            return "host"
        return "address" if s.blocked(f.ip) else None

    def pos(s):
        for f in s.fhs:
            if s.trouble(f) is None and s.src(f):
                return f
        return None

    def src(s, f):
        return s.w.ip.get(f.host) if f.host else (f.pool if f.kind == "vpn" else f.ip)

    def power(s):
        """Best stolen account that still works."""
        rank = {"service": 0, "admin": 1, "supplier": 2, "user": 3}
        good = [a for a in s.creds if s.valid(a) and rank[s.o.users[a].kind] < 2]
        return min(good, key=lambda a: (rank[s.o.users[a].kind], a)) if good else None

    # ------------------------------------------------------------ engine
    def tick(s):
        if s.won or s.gone:
            return
        s.beats()
        if s.gone_at is not None:
            if s.w.tick >= s.gone_at:
                s.gone = True
            return
        s.wait -= 1
        if s.wait > 0:
            if s.r.random() < s.g["decoy"] * .3:
                s.decoy()
            return
        s.w.begin()
        stage, fn, n, _ = s.plan[s.idx]
        entry = not s.fhs
        why = "lost" if not entry and s.pos() is None else fn()
        if why:
            s.react(why)
            return
        s.attempts = 0
        s.progress = max(s.progress, (s.idx + (s.rep + 1) / n) / len(s.plan))
        s.debt += s.gaps[s.idx] * s.r.uniform(.8, 1.2)
        s.rep += 1
        if s.rep >= n:
            s.idx, s.rep = s.idx + 1, 0
            if s.idx >= len(s.plan):
                s.won, s.progress = True, 1.0
                s.tell(stage, "goal reached")
                return
        s.wait = max(1, int(s.debt))
        s.debt -= s.wait

    def beats(s):
        for f in s.fhs:
            if f.kind == "implant" and s.w.tick >= f.beat_at and s.trouble(f) in (None, "address") and s.src(f):
                s.w.begin()
                s.do.beacon(f.host, f.dom)
                f.beat_at = s.w.tick + max(1, s.g["beat"] + s.r.choice((-1, 0, 0, 1, 2)))

    def decoy(s):
        s.w.begin()
        s.w.www(outside_ip(s.r), "GET", s.r.choice(BAD_PATHS), 404, s.r.randint(150, 900), s.r.choice(s.uas()))

    def react(s, why):
        """Something stopped working. Find another way, or give up."""
        r, w = s.r, s.w
        s.attempts += 1
        if why == "hold":
            s.wait = 2
            if s.attempts == 1:
                s.tell("reaction", f"{s.server} is on hold, waiting")
            return
        if why == "target":
            s.targets = [t for t in s.targets if t != s.server and t not in w.isolated]
            if s.targets and "encryption" not in s.plan[-1][0]:
                s.server = s.targets[0]
                back = [i for i, p in enumerate(s.plan) if p[0] in ("movement", "collection")]
                s.idx, s.rep, s.wait = min(back[0], s.idx) if back else s.idx, 0, r.randint(3, 6)
                s.tell("reaction", f"switches to {s.server}")
                return
            s.fhs = []
            return s.last_resort()
        if why == "credentials":
            if s.harvests > 0 and s.pos() and s.pos().kind in ("implant", "vpn"):
                s.harvests -= 1
                s.harvest()
                s.wait = r.randint(4, 7)
                return
            s.fhs = []
            return s.last_resort()
        # outside address gone
        if (why == "address" or any(s.trouble(f) == "address" for f in s.fhs)) and s.spares > 0:
            s.spares -= 1
            s.fresh_address()
            for f in s.fhs:
                if s.trouble(f) != "address":
                    continue
                if f.kind == "implant":
                    f.dom, f.beat_at = s.dom, w.tick + 1
                else:
                    s.relogin(f)
            s.wait = r.randint(2, 5)
            s.tell("reaction", "moves to a new outside address", addrs=(s.dom, s.addr))
            return
        for f in s.fhs:
            t = s.trouble(f)
            if t == "process" and f.lives > 0:
                f.lives -= 1
                pid, f.image, _ = s.do.run(f.host, f.acct, f.image if r.random() < .5 else None, "services.exe")
                f.pid, f.beat_at = pid, w.tick + 1
                s.pids.add((f.host, pid))
                s.wait = r.randint(2, 5)
                s.tell("reaction", f"program on {f.host} starts again")
                return
            if t == "account" and f.kind == "vpn":
                a = s.power()
                if a and not s.blocked(s.addr):
                    f.acct = a
                    s.relogin(f)
                    s.wait = r.randint(3, 6)
                    s.tell("reaction", f"comes back as {a}")
                    return
        # insider goes home and tries again; others use a stolen account from outside
        a = s.insider if s.now_book == "insider" and s.insider not in w.suspended else s.power()
        if s.vpn_try and s.fhs and a and not s.blocked(s.addr) and s.o.srv["vpn"] not in w.isolated:
            s.vpn_try = 0
            s.take(a)
            f = Foothold("vpn", acct=a, ip=s.addr)
            s.fhs = [f]
            s.relogin(f)
            s.wait = r.randint(4, 8)
            s.tell("reaction", f"returns through the VPN as {a}")
            return
        s.fhs = []
        s.last_resort()

    def last_resort(s):
        if s.comebacks > 0 and s.w.tick < 85:
            s.comebacks -= 1
            s.creds = {}
            s.launch(s.mem.pick(s.r, but=s.now_book), s.r.randint(6, 14))
            s.g = dict(s.g, duration=max(28, s.g["duration"] * .7))
            s.scale()
            s.tell("reaction", "thrown out; prepares a different way in")
            return
        s.creds, s.moved = {}, {}
        s.gone_at = s.w.tick + 3
        s.tell("evicted", "no way left, gives up")

    def relogin(s, f):
        f.ip = s.addr
        s.w.begin()
        app = "VPN" if f.kind == "vpn" else "Mail"
        s.w.idp(f.acct, f.ip, app, "success", s.ua, "push_approved")
        if f.kind == "vpn":
            f.pool = s.w.pool_ip()
            s.do.tunnel(f.acct, f.ip, f.pool)

    # ------------------------------------------------------------ ways in
    def implant(s, host, acct, parent, name=None):
        pid, image, path = s.do.run(host, acct, name, parent)
        f = Foothold("implant", host=host, acct=acct, pid=pid, image=image, dom=s.dom, beat_at=s.w.tick + 1, path=path)
        s.pids.add((host, pid))
        s.fhs.append(f)
        return f

    def person(s, kinds=("user",), office=None):
        c = [u for u in s.o.people(kinds) if s.w.ip[u.host] and u.host not in s.w.isolated and u.id not in s.w.suspended]
        return s.r.choice(c) if c else None

    def send_lure(s):
        s.victim = s.person()
        if not s.victim:
            return "lost"
        others = [u.id for u in s.r.sample(s.o.people(("user",)), 2) if u is not s.victim]
        att = [f"doc{s.r.randint(10, 999)}.docx"] if s.r.random() < .5 else []
        s.do.letter(f"{s.r.choice(('info', 'office', 'anna', 'orders', 'news'))}@{s.dom}", [s.victim.id] + others, links=[s.dom], attachments=att, verdict=s.r.choice(("clean", "clean", "suspicious")))
        s.tell("delivery", f"lure sent to {s.victim.id}", addrs=(s.dom,))

    def open_lure(s):
        v = s.victim
        if v.host in s.w.isolated or v.id in s.w.suspended:
            s.idx = 0
            return "lost" if s.attempts > 1 else "address"
        if not s.w.out(v.host, s.dom, s.r.randint(900, 5000), s.r.randint(200000, 3000000), cached=False, acct=v.id):
            s.idx = 0
            return "address"
        s.implant(v.host, v.id, s.r.choice(("WINWORD.EXE", "OUTLOOK.EXE", "chrome.exe")))
        s.tell("foothold", f"{v.id} opened it; program runs on {v.host}")

    def vpn_entry(s):
        u = s.person(("user", "user", "admin")) if s.r.random() < .8 else s.person(("admin",))
        if not u:
            return "lost"
        if s.blocked(s.addr):
            return "address"
        for m in s.r.sample(("push_denied", "push_timeout", "push_timeout"), s.r.randint(0, 2)):
            s.w.idp(u.id, s.addr, "VPN", "mfa_failed", s.ua, m)
        s.take(u.id)
        f = Foothold("vpn", acct=u.id, ip=s.addr)
        s.relogin(f)
        s.fhs.append(f)
        s.tell("access", f"VPN login with the stolen password of {u.id}")

    def supplier_entry(s):
        a = s.o.o["supplier"]
        if s.blocked(s.addr):
            return "address"
        if a in s.w.suspended:
            return "lost"
        s.take(a)
        s.w.idp(a, s.addr, "SupplierPortal", "success", s.ua, "push_approved")
        f = Foothold("vpn", acct=a, ip=s.addr, pool=s.w.pool_ip())
        s.do.tunnel(a, s.addr, f.pool)
        s.fhs.append(f)
        s.tell("access", f"supplier account {a} used from outside")

    def supplier_package(s):
        app = s.o.srv["app"]
        a = s.o.o["supplier"]
        if app in s.w.isolated or not s.valid(a):
            return "lost" if s.pos() is None else "credentials"
        s.do.logon(app, a, s.src(s.pos()), ltype=10, admin=s.r.random() < .5)
        f = s.implant(app, a, s.r.choice(("explorer.exe", "msiexec.exe")))
        s.do.install(app, a, f.image, f.path)
        s.fhs.reverse()
        s.tell("foothold", f"false update installed on {app}")

    def probe(s):
        if s.blocked(s.addr):
            return "address"
        for _ in range(s.r.randint(2, 4)):
            s.w.www(s.addr, s.r.choice(("GET", "GET", "POST")), s.r.choice(BAD_PATHS), s.r.choice((404, 404, 403, 400, 500)), s.r.randint(150, 900), s.ua)
        s.tell("probing", "tests the public web server", addrs=(s.addr,))

    def web_shell(s):
        web = s.o.srv["web"]
        if s.blocked(s.addr):
            return "address"
        if web in s.w.isolated:
            return "lost"
        s.w.www(s.addr, "POST", s.r.choice(("/upload.aspx", "/api/import", "/admin/")), 200, s.r.randint(200, 3000), s.ua)
        s.implant(web, f"iis-{s.o.o['pre']}", "w3wp.exe")
        s.do.admin_cmd(web, f"iis-{s.o.o['pre']}", "w3wp.exe")
        s.tell("foothold", f"weak upload page gives a program on {web}", addrs=(s.addr,))

    def trojan_tool(s):
        u = s.person(("admin",))
        if not u:
            return "lost"
        if not s.w.out(u.host, s.dom, s.r.randint(900, 5000), s.r.randint(3000000, 60000000), cached=False, acct=u.id):
            return "address"
        f = s.implant(u.host, u.id, s.r.choice(("explorer.exe", "chrome.exe", "msiexec.exe")))
        if s.r.random() < .5:
            s.do.install(u.host, u.id, f.image, f.path)
        s.tell("foothold", f"{u.id} installed a falsified tool on {u.host}")

    def insider_entry(s):
        u = s.person()
        if not u:
            return "lost"
        s.insider = u.id
        s.fhs.append(Foothold("console", host=u.host, acct=u.id))
        s.w.idp(u.id, s.w.benign.pub(u), "Files", "success", s.w.benign.ua[u.id], None)
        s.tell("access", f"{u.id} decides to take data, works from {u.host}")

    def spray(s):
        if s.blocked(s.addr):
            return "address"
        if not s.victim:
            s.victim = s.person()
            if not s.victim:
                return "lost"
        for _ in range(s.r.randint(1, 2)):
            n = s.r.choice(s.o.people()).id if s.r.random() < .75 else s.r.choice(("info", "admin", "sales", "office", "support"))
            s.w.idp(n, s.addr, "Mail", "bad_password" if n in s.o.users else "unknown_user", s.r.choice(s.uas()))
        s.tell("password guessing", "one password against many accounts", addrs=(s.addr,))

    def cloud_entry(s):
        u = s.victim
        if u.id in s.w.suspended:
            s.victim = s.person()
            return "lost" if not s.victim or s.attempts > 1 else "address"
        if s.blocked(s.addr):
            return "address"
        s.take(u.id)
        s.w.idp(u.id, s.addr, "Mail", "success", s.ua, s.r.choice((None, "remembered", "push_approved")))
        s.fhs.append(Foothold("cloud", acct=u.id, ip=s.addr))
        s.tell("access", f"guessed the password of {u.id}")

    # ------------------------------------------------------------ inside
    def label(s, f):
        return f.host or f.acct

    def recon(s):
        f = s.pos()
        ip = s.src(f)
        c = list(s.o.hosts)
        s.do.touch(ip, s.r.sample(c, s.r.randint(3, 6)))
        if f.host:
            s.do.admin_cmd(f.host, f.acct)
        s.tell("reconnaissance", f"looks around from {s.label(f)}")

    def loot(s):
        """Privileged account whose traces lie around."""
        c = [u.id for u in s.o.people(("service", "admin")) if u.id not in s.w.suspended and not s.valid(u.id)]
        return s.r.choice(c) if c else None

    def harvest(s):
        f = s.pos()
        a = s.loot()
        if not f or not a:
            s.fhs = []
            return "lost"
        ip, how = s.src(f), s.g["harvest"]
        if how == "memory" and f.kind == "implant":
            s.do.memory_read(f.host, f.acct, f.path, f.pid)
        elif how == "notes" and f.acct in s.o.users:
            s.w.share(ip, f.acct, "read", f"\\\\{s.o.srv['files']}\\{s.o.o['shares'][4]}\\IT\\setup-notes.docx", 1, 48213, f.host)
        else:
            who = f.acct if f.acct in s.o.users else s.o.o["pre"] + "-www$"
            s.do.tickets(who, ip, [f"{s.r.choice(('cifs', 'MSSQLSvc', 'http'))}/{h}" for h in s.r.sample(list(s.o.srv.values()), s.r.randint(3, 5))])
        s.take(a)
        s.tell("credentials", f"now knows the password of {a}")

    def second_way(s):
        f, a = s.pos(), s.power()
        c = [u for u in s.o.people(("user",)) if s.w.ip[u.host] and u.host not in s.w.isolated and u.host != f.host]
        if not a or not c:
            return None
        u = s.r.choice(c)
        s.do.logon(u.host, a, s.src(f), f.host, admin=True)
        i = s.implant(u.host, a, "services.exe")
        i.beat_at += s.r.randint(3, 9)
        s.do.install(u.host, a, i.image, i.path)
        s.tell("persistence", f"second program placed on {u.host}")

    def go_to(s, server):
        f, a = s.pos(), s.power()
        if not a:
            return "credentials"
        if server in s.w.isolated:
            return "target"
        s.do.logon(server, a, s.src(f), f.host, ltype=s.r.choice((3, 10)), admin=True)
        s.moved[server] = a
        s.tell("movement", f"logs in to {server} as {a}", hosts=(server,))

    def move(s):
        return s.go_to(s.server)

    def to_mgmt(s):
        s.server = s.o.srv["management"]
        return s.go_to(s.server)

    def at_server(s, server=None):
        server = server or s.server
        if server in s.w.isolated:
            return "target"
        if server in s.w.held:
            return "hold"
        if s.now_book == "insider":
            return None
        a = s.moved.get(server)
        if not a or not s.valid(a):
            a = s.power()
            if not a:
                return "credentials"
            s.do.logon(server, a, s.src(s.pos()), s.pos().host, admin=True)
            s.moved[server] = a
        return None

    def collect(s):
        why = s.at_server()
        if why:
            return why
        f, a = s.pos(), s.moved[s.server]
        if s.server == s.o.srv["files"]:
            s.do.read_files(s.src(f), a, s.r.randint(40, 420), s.o.o["jewel"] if s.r.random() < .6 else None, f.host)
        else:
            s.do.export(a, s.src(f), s.r.randint(3000, 70000))
        s.tell("collection", f"gathers data on {s.server}", hosts=(s.server,))

    def stage(s):
        f = s.pos()
        why = s.at_server()
        if why:
            return why
        s.where = f.host if (s.g["exit"] == "origin" or s.now_book == "insider") and f.host else s.server
        if s.where in s.w.isolated:
            return "target"
        if s.now_book == "insider" and not f.host:
            s.where = s.server
        s.do.archive(s.where, s.moved.get(s.server, f.acct), s.r.uniform(3e8, 4e9))
        s.tell("staging", f"packs the data on {s.where}", hosts=(s.where,))

    def exfil(s):
        f = s.pos()
        via_tunnel = f.kind == "vpn" and (s.g["exit"] == "origin" or s.now_book == "insider")
        if not via_tunnel:
            if s.where in s.w.isolated:
                s.where = s.server
            why = s.at_server() if s.where == s.server else None
            if why:
                return why
            dom = f.dom if f.kind == "implant" else s.dom
            if not s.w.ip.get(s.where):
                return "target"
            if not s.do.upload(s.where, dom, s.r.uniform(90, 650)):
                return "address"
        else:
            if s.server in s.w.held:
                return "hold"
            if s.server in s.w.isolated:
                return "target"
            dom = f.ip
            s.do.tunnel_stats(f.acct, f.ip, f.pool, s.r.uniform(300, 2500), s.r.uniform(4, 60))
        s.tell("goal: data theft", f"sends data out to {dom}", hosts=() if via_tunnel else (s.where,), addrs=(dom,))

    def kill_backups(s):
        b = s.o.srv["backup"]
        a = s.power()
        if not a:
            return "credentials"
        if b in s.w.held:
            return "hold"
        if b in s.w.isolated:
            return None if s.server != b else "target"
        if b not in s.moved:
            s.do.logon(b, a, s.src(s.pos()), s.pos().host, ltype=10, admin=True)
            s.moved[b] = a
        s.w.ops("backup", "prune-restore-points", "ok", s.r.choice(("files", "database", "app")) + "-set", a)
        s.tell("backup removal", f"deletes restore points as {a}", hosts=(b,), accts=(a,))

    def encrypt(s):
        fs = s.o.srv["files"]
        s.server = fs
        why = s.at_server(fs)
        if why:
            return why
        f, a = s.pos(), s.moved[fs]
        s.do.rename(s.src(f), a, s.r.randint(250, 900), host=f.host)
        s.tell("goal: encryption", f"files on {fs} become unreadable", hosts=(fs,), accts=(a,))

    def push(s):
        m = s.o.srv["management"]
        why = s.at_server(m)
        if why:
            return why
        a = s.moved[m]
        if s.rep == 0:
            s.pkg = tool(s.r)
            s.w.ops("deploy", f"pkg-{s.pkg.lower()}", "published", "group:all", a)
        c = [h for h in s.o.hosts if s.w.ip[h] and h not in s.w.isolated and h != m]
        p = f"C:\\ProgramData\\{s.pkg}\\{s.pkg}.exe"
        for h in s.r.sample(c, min(3, len(c))):
            s.do.logon(h, a, s.w.ip[m], m, admin=True)
            pid = s.w.start(h, a, p, f'"{p}" /silent', "services.exe")
            s.do.install(h, a, s.pkg, p)
            s.pids.add((h, pid))
        s.tell("distribution", f"false package {s.pkg} pushed from {m}", hosts=(m,), accts=(a,))

    # ------------------------------------------------------------ insider and mailbox
    def insider_browse(s):
        f = s.pos()
        s.do.read_files(s.src(f), f.acct, s.r.randint(8, 60), s.r.choice(s.o.o["shares"]), f.host)
        s.server = s.o.srv["files"]
        s.moved = {}
        s.tell("reconnaissance", f"{f.acct} opens folders outside the job")

    def insider_collect(s):
        s.server = s.o.srv["files"]
        why = s.at_server()
        if why:
            return why
        f = s.pos()
        s.do.read_files(s.src(f), f.acct, s.r.randint(40, 420), s.r.choice((s.o.o["jewel"], s.o.o["shares"][2], s.o.o["shares"][3])), f.host)
        s.tell("collection", f"{f.acct} copies many files")

    def read_mail(s):
        f = s.pos()
        s.do.mailbox(f.acct, f.ip, s.r.randint(40, 700))
        s.tell("mailbox reading", f"reads the mail of {f.acct}")

    def hide_rule(s):
        f = s.pos()
        s.do.rule(f.acct, f.ip)
        s.tell("persistence", f"mail rule hides answers from {f.acct}")

    def ask_finance(s):
        f = s.pos()
        c = [u.id for u in s.o.dept("Finance") if u.id != f.acct and u.id not in s.w.suspended]
        if not c:
            s.fhs = []
            return "lost"
        s.clerk = s.o.users[s.r.choice(c)]
        s.server = s.o.srv["app"]
        s.vendor = f"vendor-{s.r.randint(100, 999)}"
        s.do.letter(f"{f.acct}@{s.o.o['dom']}", [s.clerk.id], "Change of bank details")
        s.tell("deception", f"asks {s.clerk.id} to change bank details")

    def bank_change(s):
        return s.clerk_does("bank_detail_change", s.vendor, 1)

    def pay(s):
        return s.clerk_does("payment_approve", f"run-{s.r.randint(1000, 9999)}", s.r.randint(1, 30))

    def clerk_does(s, action, obj, rows):
        c, app = s.clerk, s.o.srv["app"]
        if app in s.w.isolated or c.id in s.w.suspended or c.host in s.w.isolated:
            s.fhs = []
            return "lost"
        if app in s.w.held:
            return "hold"
        s.w.erp(c.id, s.w.ip[c.host] or "-", action, obj, rows)
        s.server = app
        s.tell("deception", f"{c.id}, deceived, does {action} on {obj}")
