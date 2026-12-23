"""Sealed practice arena: a synthetic log simulator. No real systems, no real attack code."""
import copy
import hashlib
import random
from datetime import datetime, timezone

from attacker import Attack, Memory  # noqa: F401  (Memory is part of the public interface)

T0 = 1778580000            # 2026-05-12T10:00:00Z is the start of tick 0
TICK_SECONDS = 60          # simulated seconds in one tick
HISTORY = 60
RANGES = [("192.0.2.", 1), ("198.51.100.", 1), ("203.0.113.", 1), ("198.18.", 2), ("198.19.", 2)]

FIRST = "Ana Ben Carla Dov Elif Farid Greta Hugo Ines Jonas Kemi Lars Mina Noor Omar Petra Quinn Rosa Samir Tova Uri Vera Wen Yara Zane Iris Milo Nadia Oscar Lena".split()
LAST = "Abel Brandt Costa Dahl Eker Fonseca Gruber Haas Ibarra Jansen Kaya Lind Moreau Novak Okoye Prins Quist Rossi Sato Tamm Ueda Voss Weiss Yilmaz Zeman Adler Bloom Cohen Duarte Ek".split()
WORDS = "sync helper report agent update asset inventory notes panel bridge index cache portal metric form print scan relay setup client".split()
SITE = "north cloud bright open clear swift blue metro prime green nova river alpha union delta".split()
SITE2 = "desk files stack point works metrics hub mail cdn docs link base tools grid".split()

ORGS = {
    1: dict(name="Larkfield Engineering", net="10.41", nets=(10, 20), staff=15, ws=12, wsname="LFE-PC{:02d}",
            idf=lambda f, l: f"{f}.{l}",
            servers=dict(directory="LFE-DIR1", files="LFE-FILES", database="LFE-SQL", backup="LFE-BKP",
                         application="LFE-APP1", web="LFE-WEB", vpn="LFE-GATE"),
            svc=dict(backup="svc.backup", web="svc.web", deploy="svc.deploy"), vendor="ext.northcad",
            stores=["projects", "drawings", "finance", "people"], jobs=["Structural engineer", "Project manager", "Drafter"]),
    2: dict(name="Medora Clinics", net="10.88", nets=(1, 2), staff=17, ws=11, wsname="desk-{:03d}",
            idf=lambda f, l: f"{f[0]}{l}",
            servers=dict(directory="core-id", files="core-share", database="core-records", backup="core-share",
                         application="core-records", web="edge-booking", vpn="edge-access"),
            svc=dict(backup="job-archive", web="job-booking", deploy="job-rollout"), vendor="sup-imaging",
            stores=["patients", "scans", "accounts", "staff"], jobs=["Nurse", "Physician", "Receptionist"]),
    3: dict(name="Quayline Freight", net="172.22", nets=(5, 9), staff=13, ws=10, wsname="QF-L{:02d}",
            idf=lambda f, l: f"{l}{f[0]}",
            servers=dict(directory="QF-AD", files="QF-NAS", database="QF-ORDERS", backup="QF-VAULT",
                         application="QF-TMS", web="QF-TRACK", vpn="QF-AD"),
            svc=dict(backup="sa_vault", web="sa_track", deploy="sa_push"), vendor="tp_scales",
            stores=["manifests", "customs", "ledger", "contracts"], jobs=["Dispatcher", "Customs agent", "Fleet planner"]),
}
ROLE_TEXT = dict(directory="directory server", files="file server", database="database server", backup="backup server",
                 application="application server", web="public web server", vpn="remote access gateway")
CORE_JOBS = ["IT administrator", "IT support", "Finance manager", "Accounts clerk", "Managing director",
             "Software developer", "HR manager", "Marketing designer"]

# ---- one shared vocabulary, used for everything that happens in the arena
SCRIPT_PAIRS = [(p, i) for p in ("outlook.exe", "winword.exe", "excel.exe", "explorer.exe", "svchost.exe", "w3wp.exe", "node.exe", "remotehelp.exe")
                for i in ("powershell.exe", "wscript.exe", "rundll32.exe", "python.exe", "cmd.exe")]
SCRIPT_CMD = {"powershell.exe": r"powershell.exe -NoProfile -File C:\ProgramData\{a}\{b}.ps1",
              "wscript.exe": r"wscript.exe C:\ProgramData\{a}\{b}.js",
              "rundll32.exe": r"rundll32.exe C:\ProgramData\{a}\{b}.dll,Start",
              "python.exe": r"python.exe C:\ProgramData\{a}\{b}.py",
              "cmd.exe": r"cmd.exe /c C:\ProgramData\{a}\{b}.bat"}
RECON = [("whoami.exe", "whoami /all"), ("net.exe", 'net group "Domain Admins" /domain'), ("nltest.exe", "nltest /dclist:"),
         ("ipconfig.exe", "ipconfig /all"), ("quser.exe", "quser"), ("net.exe", "net view /all"),
         ("systeminfo.exe", "systeminfo"), ("tasklist.exe", "tasklist /v"), ("net.exe", "net use")]
CARE = {"snap": ("vssadmin.exe", "vssadmin delete shadows /for=D: /oldest"),
        "snaplist": ("vssadmin.exe", "vssadmin list shadows"),
        "dirdump": ("ntdsutil.exe", r"ntdsutil ifm create full D:\Maintenance"),
        "dump": ("sqlcmd.exe", r"sqlcmd -Q BACKUP DATABASE main TO DISK=D:\Export\main.bak"),
        "zip": ("7z.exe", r"7z.exe a D:\Export\{b}.7z D:\Export"),
        "stop": ("sc.exe", "sc stop {b}svc"),
        "pkg": ("node.exe", "node.exe npm install {a}-{b}"),
        "msi": ("msiexec.exe", r"msiexec /i \\deploy\{a}-{b}.msi /qn")}
APPS = [("explorer.exe", "outlook.exe", "outlook.exe"), ("explorer.exe", "chrome.exe", "chrome.exe"),
        ("explorer.exe", "excel.exe", "excel.exe"), ("explorer.exe", "winword.exe", "winword.exe"),
        ("explorer.exe", "teams.exe", "teams.exe"), ("services.exe", "svchost.exe", "svchost.exe -k netsvcs"),
        ("explorer.exe", "remotehelp.exe", "remotehelp.exe"), ("explorer.exe", "node.exe", "node.exe server.js")]
CLOUD_APPS = ["mail", "drive", "finance-app", "admin-portal", "vpn", "chat"]
CHANGES = {"mail_rule": 5, "app_consent": 4, "role_grant": 3, "account_create": 2, "password_reset": 5, "mfa_device_add": 4,
           "scheduled_task": 7, "backup_policy": 2, "security_policy": 2, "software_package": 4,
           "supplier_bank_change": 4, "payment_approve": 12, "share_link": 9, "service_stop": 3}
HOST_CHANGES = {"scheduled_task", "backup_policy", "software_package", "service_stop", "security_policy"}


class World:
    def __init__(self, seed, memory=None, attack=True, org=1):
        if org not in ORGS:
            raise ValueError("org must be 1, 2 or 3")
        self.seed, self.org = seed, org
        self.memory = memory if memory is not None else Memory()
        self._build_org(org)
        self._salt = f"{org}/{seed}"
        self._rn = random.Random(self._salt + "/noise")
        self._ra = random.Random(self._salt + "/actions")
        self.max_ticks = random.Random(self._salt + "/len").randint(100, 130)
        self.tick, self._state = 0, "running"
        self._log, self._pending, self._used = [], [], []
        self._locked, self._cut, self._blocked, self._killed, self._undone, self._logout = set(), set(), set(), set(), set(), set()
        self._changes, self._pids, self._outside = {}, set(), set()
        self._accounts = {a["id"] for a in self._acc}
        self._costs = []
        self._pid = {}
        self._plan = {t: [] for t in range(-HISTORY, self.max_ticks + 1)}
        self._ordinary_day()
        self._attack = Attack(self, random.Random(self._salt + "/other"), self.memory) if attack else None
        for t in range(-HISTORY, 1):
            self._publish(t, self._plan[t])

    # ------------------------------------------------------------ organisation
    def _build_org(self, org):
        o = self.o = ORGS[org]
        r = random.Random(f"org-{org}")
        first, last = FIRST[:], LAST[:]
        r.shuffle(first), r.shuffle(last)
        jobs = CORE_JOBS + [r.choice(o["jobs"]) for _ in range(o["staff"] - len(CORE_JOBS))]
        self.newnames = [(first[i], last[i]) for i in range(o["staff"], 30)]
        self.people, self._acc, self._mach = [], [], []
        for i, job in enumerate(jobs):
            pid = o["idf"](first[i], last[i]).lower()
            p = dict(id=pid, title=job, home=self._ip(r), ws=None)
            self.people.append(p)
            self._acc.append(dict(id=pid, title=job, name=f"{first[i]} {last[i]}", type="person"))
        for k, s in o["svc"].items():
            self._acc.append(dict(id=s, title={"backup": "Backup jobs", "web": "Web site service", "deploy": "Software deployment"}[k], name=s, type="service"))
        self._acc.append(dict(id=o["vendor"], title="Supplier remote support", name=o["vendor"], type="external"))
        a, b = o["nets"]
        self.networks = [f"{o['net']}.{a}.0/24", f"{o['net']}.{b}.0/24"]
        nums = r.sample(range(20, 220), o["ws"])
        for i in range(o["ws"]):
            p = self.people[i]
            p["ws"] = o["wsname"].format(i * 3 + 4)
            self._mach.append(dict(name=p["ws"], ip=f"{o['net']}.{a}.{nums[i]}", role="workstation", owner=p["id"]))
        self.srv, kinds = o["servers"], {}
        for k, n in self.srv.items():
            kinds.setdefault(n, []).append(ROLE_TEXT[k])
        for i, (n, ks) in enumerate(kinds.items()):
            self._mach.append(dict(name=n, ip=f"{o['net']}.{b}.{10 + i * 7}", role=" and ".join(ks), owner=self.people[0]["id"]))
        self.ipof = {m["name"]: m["ip"] for m in self._mach}
        self._names = {m["ip"]: m["name"] for m in self._mach}
        self.servers = list(kinds)
        self.staff = {p["id"]: p for p in self.people}
        self.office = self._ip(r)
        self.saas = [self._ip(r) for _ in range(28)]
        self.vendor_home, self.offsite = self._ip(r), self._ip(r)
        self.partners = [self._dom(r) for _ in range(12)]
        self.domain = o["name"].split()[0].lower() + ".example"
        self.title = {a["id"]: a["title"] for a in self._acc}

    @staticmethod
    def _ip(r):
        p, n = r.choice(RANGES)
        return p + ".".join(str(r.randint(2, 250)) for _ in range(n))

    @staticmethod
    def _dom(r):
        return f"{r.choice(SITE)}{r.choice(SITE2)}{r.randint(2, 99)}.example"

    def _name_of(self, ip):
        if ip not in self._names:
            r = random.Random("dns" + ip)
            self._names[ip] = None if r.random() < .25 else self._dom(r)
        return self._names[ip]

    def by_job(self, *words):
        return [p for p in self.people if any(w in p["title"] for w in words)]

    # --------------------------------------------------------------- event builders (shared by all activity)
    def _ev(self, r, t, cls, ok, actor, host=None, ip=None, **parts):
        unix = T0 + t * TICK_SECONDS + r.randint(0, TICK_SECONDS - 1)
        e = {"seq": 0, "time": {"unix": unix, "iso": datetime.fromtimestamp(unix, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
             "class": cls, "outcome": "ok" if ok else "denied", "actor": {"account": actor},
             "host": {"name": host, "ip": self.ipof[host]} if host else None,
             "remote": {"ip": ip, "name": self._name_of(ip)} if ip else None}
        e.update(parts)
        return e

    def signin(self, r, t, who, app, ip, factor="token", client="browser", device="managed", why=None):
        return self._ev(r, t, "signin", why is None, who, None, ip, auth={
            "app": app, "factor": factor, "client": client, "device": device, "reason": why})

    def logon(self, r, t, who, host, src, method="share", ok=True):
        return self._ev(r, t, "logon", ok, who, host, self.ipof.get(src, src), logon={"method": method})

    def process(self, r, t, who, host, parent, image, cmd, pid=None):
        cmd = cmd.replace("{a}", r.choice(WORDS)).replace("{b}", r.choice(WORDS))
        return self._ev(r, t, "process", True, who, host, None, process={
            "pid": pid or r.randint(900, 29000), "image": image, "parent": parent, "command": cmd})

    def network(self, r, t, who, host, ip, port, sent, recv, image, pid, inbound=False, ok=True):
        return self._ev(r, t, "network", ok, who, host, self.ipof.get(ip, ip), network={
            "direction": "inbound" if inbound else "outbound", "port": port, "bytes_sent": int(sent), "bytes_received": int(recv),
            "seconds": max(1, int(r.lognormvariate(2, 1)))}, process={"pid": pid, "image": image})

    def file(self, r, t, who, store, op, items, size, host=None, ip=None):
        return self._ev(r, t, "file", True, who, host, self.ipof.get(ip, ip), file={
            "store": store, "path": f"/{r.choice(WORDS)}/{r.choice(WORDS)}", "action": op, "items": int(items), "bytes": int(size)})

    def change(self, r, t, who, kind, target, ip, host=None, value=None):
        return self._ev(r, t, "admin", True, who, host if kind in HOST_CHANGES else None, self.ipof.get(ip, ip), change={
            "id": "chg-" + self.hexid(r), "type": kind, "target": target, "value": value or self.change_value(r, kind)})

    def mail(self, r, t, sender, rcpt, direction, attachment=None, links=0):
        return self._ev(r, t, "mail", True, rcpt if direction != "outbound" else sender, None, None, mail={
            "direction": direction, "from": sender, "to": rcpt, "attachment": attachment, "links": links})

    @staticmethod
    def hexid(r):
        return "%08x" % r.getrandbits(32)

    def change_value(self, r, kind):
        w = r.choice(WORDS)
        return {"mail_rule": lambda: r.choice(["move to folder", "forward to " + self.someone(r)]),
                "app_consent": lambda: f"{w} {r.choice(WORDS)}: " + r.choice(["read mail", "read files", "read calendar"]),
                "role_grant": lambda: r.choice(["helpdesk", "file admin", "domain admin", "cloud admin"]),
                "account_create": lambda: "standard user", "password_reset": lambda: "temporary password",
                "mfa_device_add": lambda: r.choice(["phone", "tablet"]),
                "scheduled_task": lambda: r.choice(["hourly ", "daily ", "at logon "]) + w,
                "backup_policy": lambda: r.choice(["retention 7 days", "retention 30 days", "job paused", "job resumed"]),
                "security_policy": lambda: r.choice(["exclusion added", "scan time changed", "exclusion removed"]),
                "software_package": lambda: f"{w}-{r.choice(WORDS)} published",
                "supplier_bank_change": lambda: "account ending %04d" % r.randint(0, 9999),
                "payment_approve": lambda: "%d EUR" % int(r.lognormvariate(8.6, 1)),
                "share_link": lambda: r.choice(["anyone", "company", "company", "named people"]),
                "service_stop": lambda: w + "svc"}[kind]()

    def someone(self, r):
        d = r.choice(self.partners) if r.random() < .6 else self._dom(r)
        return f"{r.choice(FIRST).lower()}@{d}"

    def new_account(self, r):
        f, l = r.choice(self.newnames)
        return self.o["idf"](f, l).lower()

    def supplier(self, r):
        return r.choice(self.partners)

    def fixed_pid(self, host, image):
        return self._pid.setdefault((host, image), int(hashlib.sha256(f"{self._salt}{host}{image}".encode()).hexdigest()[:6], 16) % 27000 + 1000)

    # ---------------------------------------------------------------- ordinary life
    def _ordinary_day(self):
        r = self._rn
        for t in self._plan:
            for _ in range(r.randint(7, 13)):
                self._plan[t] += self._routine(r, t)
        stories = [getattr(self, n) for n in sorted(dir(self)) if n.startswith("_story_")]
        for s in r.sample(stories, r.randint(3, 6)):
            s(r, r.randint(-HISTORY, self.max_ticks - 12))

    def _put(self, t, *evs):
        if t in self._plan:
            self._plan[t] += evs

    def _where(self, r, p):
        x = r.random()
        return self.office if p["ws"] and x < .75 else (p["home"] if x < .96 else self._ip(r))

    def _routine(self, r, t):
        p = r.choice(self.people)
        me, ws = p["id"], p["ws"] or r.choice(self.people[:self.o["ws"]])["ws"]
        srv, svc = self.srv, self.o["svc"]
        it = r.choice(self.people[:2])
        x = r.random()
        if x < .13:
            app = r.choice(["mail", "mail", "drive", "chat", "vpn"] + (["finance-app"] if p in self.by_job("Finance", "Accounts", "director") else [])
                           + (["admin-portal"] if "IT" in p["title"] else []))
            ip = p["home"] if app == "vpn" else self._where(r, p)
            fac = r.choice(["token", "token", "push", "code"]) if app != "vpn" else r.choice(["push", "code", "password"])
            cl = r.choice(["browser", "desktop", "mobile", "browser", "script"] if "IT" in p["title"] or "dev" in p["title"] else ["browser", "desktop", "mobile"])
            dev = "unknown" if r.random() < (.3 if cl == "mobile" else .05) else "managed"
            out = [self.signin(r, t, me, app, ip, fac, cl, dev)]
            if r.random() < .07:
                out = [self.signin(r, t, me, app, ip, "password", cl, dev, r.choice(["bad_password", "bad_password", "push_refused"]))] + out
            if app == "vpn" and r.random() < .5:
                out.append(self.logon(r, t, me, ws, srv["vpn"], "remote_desktop"))
            return out
        if x < .27:
            a = r.choice(APPS[:6])
            return [self.process(r, t, me, ws, *a, pid=self.fixed_pid(ws, a[1]))]
        if x < .52:
            im = r.choice(["chrome.exe", "chrome.exe", "outlook.exe", "teams.exe", "svchost.exe"])
            ip = r.choice(self.saas) if r.random() < .8 else self._ip(r)
            return [self.network(r, t, me, ws, ip, r.choice([443] * 9 + [80]), r.lognormvariate(10, 1.6), r.lognormvariate(12, 1.7), im, self.fixed_pid(ws, im))]
        if x < .66:
            store, host = (r.choice(self.o["stores"]), srv["files"]) if r.random() < .6 else (r.choice(["drive", "mail", "drive", "finance-app"]), None)
            n = max(1, int(r.lognormvariate(1.2, 1.1)))
            op = r.choice(["read", "read", "read", "write", "write", "rename", "delete"])
            out = [self.file(r, t, me, store, op, n, n * r.lognormvariate(12, 1.2), host, ws if host else self._where(r, p))]
            if host and r.random() < .3:
                out.append(self.logon(r, t, me, host, ws, "share"))
            return out
        if x < .77:
            d = r.choice(["inbound"] * 5 + ["outbound"] * 3 + ["internal"] * 2)
            att = r.choice([None] * 6 + ["pdf", "docx", "xlsx", "zip"])
            other = self.someone(r)
            a, b = (other, me) if d == "inbound" else (me, other) if d == "outbound" else (me, r.choice(self.people)["id"])
            return [self.mail(r, t, a, b, d, att, r.choice([0, 0, 0, 1, 2]))]
        if x < .85:
            im = "w3wp.exe"
            return [self.network(r, t, svc["web"], srv["web"], self._ip(r), 443, r.lognormvariate(11, 1.5), r.lognormvariate(8, 1.2), im,
                                 self.fixed_pid(srv["web"], im), True, r.random() > .06)]
        if x < .91:
            k = r.random()
            if k < .35:
                return [self.logon(r, t, svc["web"], srv["database"], srv["web"], "service"),
                        self.file(r, t, svc["web"], "main-db", "read", r.lognormvariate(3, 1), r.lognormvariate(11, 1.2), srv["database"], srv["web"])]
            if k < .55:
                pid = self.fixed_pid(srv["backup"], "svchost.exe")
                return [self.logon(r, t, svc["backup"], r.choice(self.servers), srv["backup"], "service"),
                        self.network(r, t, svc["backup"], srv["backup"], self.offsite, 443, r.lognormvariate(17.5, .8), 9000, "svchost.exe", pid)]
            if k < .8:
                h = r.choice(self.servers)
                return [self.logon(r, t, it["id"], h, it["ws"], r.choice(["remote_desktop", "remote_desktop", "shell"]))]
            return [self.logon(r, t, svc["deploy"], r.choice(self._mach)["name"], srv["application"], "service")]
        if x < .945:   # scripts, helpers and updaters
            par, im = r.choice(SCRIPT_PAIRS)
            who, h = (svc["web"], srv["web"]) if par == "w3wp.exe" else (self.by_job("developer")[0]["id"], self.by_job("developer")[0]["ws"]) if par == "node.exe" \
                else (self.o["vendor"], srv["application"]) if par == "remotehelp.exe" else (me, ws)
            if par == "w3wp.exe" and r.random() < .5 or par == "remotehelp.exe" and r.random() < .5:
                return []
            pid = r.randint(900, 29000)
            out = [self.process(r, t, who, h, par, im, SCRIPT_CMD[im], pid)]
            if r.random() < .6:
                ip = r.choice(self.saas) if r.random() < .65 else self._ip(r)
                for i in range(r.choice([1, 1, 2, 5])):
                    u = t + i * 4 + (r.randint(0, 1) if i else 0)
                    self._put(u, self.network(r, u, who, h, ip, 443, r.lognormvariate(8.5, 1), r.lognormvariate(9, 1.3), im, pid))
            return out
        if x < .965:   # support staff at work
            h = r.choice([it["ws"], it["ws"], ws, r.choice(self.servers)])
            who = r.choice([it["id"], it["id"], it["id"], me, svc[r.choice(list(svc))]])
            im, c = r.choice(RECON) if r.random() < .75 else r.choice(list(CARE.values()))
            return [self.process(r, t, who, h, r.choice(["cmd.exe", "powershell.exe"]), im, c)]
        if x < .985:
            return self._ordinary_change(r, t)
        if x < .99:
            who = r.choice(self.people)["id"]
            return [self.signin(r, t, who, r.choice(["mail", "vpn"]), self._ip(r), "password", r.choice(["browser", "script"]), "unknown", "bad_password")]
        return []

    def _ordinary_change(self, r, t, kind=None, who=None):
        kind = kind or r.choices(list(CHANGES), list(CHANGES.values()))[0]
        it, fin = self.people[r.random() < .4], r.choice(self.by_job("Finance", "Accounts"))
        p = r.choice(self.people)
        host = None
        if kind in ("mail_rule", "app_consent", "mfa_device_add", "share_link"):
            who, tgt = p, p["id"] if kind != "share_link" else r.choice(["drive"] + self.o["stores"])
        elif kind in ("supplier_bank_change", "payment_approve"):
            who, tgt = fin, self.supplier(r)
        else:
            who, tgt = it, p["id"]
            if kind == "account_create":
                tgt = self.new_account(r)
            if kind in HOST_CHANGES:
                host = tgt = r.choice([self.srv["backup"]] if kind == "backup_policy" else [self.srv["application"]] if kind == "software_package"
                                      else [m["name"] for m in self._mach])
                if kind == "scheduled_task" and r.random() < .5:
                    m = r.choice([m for m in self._mach if m["role"] == "workstation"])
                    who, host, tgt = self.staff[m["owner"]], m["name"], m["name"]
        ip = who["ws"] if host or (who in self.people[:2] and r.random() < .5) else self._where(r, who)
        if kind in ("software_package", "backup_policy", "scheduled_task") and r.random() < .3:
            job = self.o["svc"]["backup" if kind == "backup_policy" else "deploy"]
            return [self.change(r, t, job, kind, tgt, self.srv["backup" if kind == "backup_policy" else "application"], host)]
        return [self.change(r, t, who["id"], kind, tgt, ip, host)]

    # a few awkward but innocent episodes; an ordinary day holds only some of them
    def _story_travel(self, r, t):
        p, ip = r.choice(self.people), self._ip(r)
        self._put(t, self.signin(r, t, p["id"], "mail", ip, "password", "browser", "unknown", "push_refused"))
        self._put(t + 1, self.signin(r, t + 1, p["id"], "mail", ip, "push", "browser", "unknown"),
                  self.file(r, t + 1, p["id"], "mail", "read", r.randint(15, 80), 4e6, None, ip))
        self._put(t + 3, self.signin(r, t + 3, p["id"], "drive", ip, "token", "browser", "unknown"))
        self._put(t + 6, self.change(r, t + 6, p["id"], "mfa_device_add", p["id"], ip))

    def _story_newhire(self, r, t):
        it, n = self.people[0], self.new_account(r)
        self._put(t, self.change(r, t, it["id"], "account_create", n, it["ws"]))
        self._put(t + 2, self.change(r, t + 2, it["id"], "role_grant", n, it["ws"]))
        self._put(t + 5, self.signin(r, t + 5, n, "mail", self.office, "push", "browser", "managed"))

    def _story_bigupload(self, r, t):
        p, ip = r.choice([q for q in self.people if q["ws"]]), self._ip(r)
        self._put(t, self.file(r, t, p["id"], r.choice(self.o["stores"]), "read", r.randint(20, 200), 4e8, self.srv["files"], p["ws"]))
        for i in range(r.randint(1, 4)):
            u = t + 2 + 4 * i
            self._put(u, self.network(r, u, p["id"], p["ws"], ip, 443, r.uniform(4e7, 3e8), 40000, "chrome.exe", self.fixed_pid(p["ws"], "chrome.exe")))

    def _story_forgot(self, r, t):
        p = r.choice(self.people)
        for i in range(r.randint(3, 6)):
            self._put(t + i // 2, self.signin(r, t + i // 2, p["id"], "mail", p["home"], "password", "browser", "managed", "bad_password"))
        self._put(t + 4, self.change(r, t + 4, self.people[1]["id"], "password_reset", p["id"], self.office))
        self._put(t + 5, self.signin(r, t + 5, p["id"], "mail", p["home"], "push", "browser", "managed"))

    def _story_audit(self, r, t):
        it = self.people[r.random() < .3]
        for i, h in enumerate(r.sample(self.servers, 4)):
            im, c = r.choice(RECON)
            self._put(t + i, self.logon(r, t + i, it["id"], h, it["ws"], "remote_desktop"), self.process(r, t + i, it["id"], h, "powershell.exe", im, c))

    def _story_tidy(self, r, t):
        p = r.choice([q for q in self.people if q["ws"]])
        for i in range(r.randint(1, 3)):
            n = r.randint(60, 900)
            self._put(t + i, self.file(r, t + i, p["id"], r.choice(self.o["stores"]), r.choice(["rename", "write", "delete"]), n, n * 3e5, self.srv["files"], p["ws"]))

    def _story_supplier(self, r, t):
        v, h = self.o["vendor"], self.srv["application"]
        ip = self.vendor_home if r.random() < .6 else self._ip(r)
        pid = self.fixed_pid(h, "remotehelp.exe")
        self._put(t, self.signin(r, t, v, "vpn", ip, "password", "desktop", "unknown"))
        self._put(t + 1, self.logon(r, t + 1, v, h, self.srv["vpn"], "remote_desktop"), self.process(r, t + 1, v, h, "explorer.exe", "remotehelp.exe", "remotehelp.exe", pid))
        for i in range(3):
            self._put(t + 2 + 4 * i, self.network(r, t + 2 + 4 * i, v, h, ip, 443, r.lognormvariate(11, 1), r.lognormvariate(10, 1), "remotehelp.exe", pid))
        self._put(t + 5, self.process(r, t + 5, v, h, "remotehelp.exe", "cmd.exe", SCRIPT_CMD["cmd.exe"]), self.change(r, t + 5, v, "service_stop", h, self.srv["vpn"], h))

    def _story_maintenance(self, r, t):
        it, h = self.people[0], self.srv["backup"]
        self._put(t, self.logon(r, t, it["id"], h, it["ws"], "remote_desktop"), self.change(r, t, it["id"], "backup_policy", h, it["ws"], h))
        self._put(t + 1, self.process(r, t + 1, it["id"], h, "cmd.exe", *CARE["snap"]), self.change(r, t + 1, it["id"], "security_policy", h, it["ws"], h))
        self._put(t + 3, self.change(r, t + 3, it["id"], "service_stop", h, it["ws"], h))

    def _story_invoice(self, r, t):
        p, s = r.choice(self.by_job("Finance", "Accounts")), self.supplier(r)
        ip = p["home"] if r.random() < .4 else self.office
        self._put(t, self.mail(r, t, "billing@" + s, p["id"], "inbound", "pdf", 1))
        self._put(t + 3, self.signin(r, t + 3, p["id"], "finance-app", ip), self.change(r, t + 3, p["id"], "supplier_bank_change", s, ip))
        self._put(t + 8, self.change(r, t + 8, p["id"], "payment_approve", s, ip))

    def _story_holiday(self, r, t):
        p = r.choice(self.people)
        ip = p["home"]
        self._put(t, self.change(r, t, p["id"], "mail_rule", p["id"], ip, None, "forward to " + self.someone(r)))
        self._put(t + 2, self.change(r, t + 2, p["id"], "app_consent", p["id"], ip), self.change(r, t + 2, p["id"], "share_link", "drive", ip, None, "anyone"))

    def _story_developer(self, r, t):
        p, ip = self.by_job("developer")[0], self._ip(r)
        pid = r.randint(900, 29000)
        self._put(t, self.process(r, t, p["id"], p["ws"], "cmd.exe", *CARE["pkg"]), self.process(r, t, p["id"], p["ws"], "node.exe", "python.exe", SCRIPT_CMD["python.exe"], pid))
        self._put(t + 2, self.logon(r, t + 2, p["id"], self.srv["application"], p["ws"], "shell"))
        for i in range(r.randint(3, 8)):
            self._put(t + 1 + 5 * i, self.network(r, t + 1 + 5 * i, p["id"], p["ws"], ip, 443, r.lognormvariate(9, 1), r.lognormvariate(9, 1), "python.exe", pid))

    def _story_macro(self, r, t):
        p, im = r.choice(self.by_job("Finance", "Accounts", "HR")), r.choice(["powershell.exe", "wscript.exe"])
        pid = r.randint(900, 29000)
        self._put(t, self.mail(r, t, self.someone(r), p["id"], "inbound", "xlsx", 0))
        self._put(t + 1, self.process(r, t + 1, p["id"], p["ws"], "excel.exe", im, SCRIPT_CMD[im], pid), self.network(r, t + 1, p["id"], p["ws"], self._ip(r), 443, 9000, 60000, im, pid))

    def _story_export(self, r, t):
        it, h = self.people[r.random() < .5], self.srv["database"]
        self._put(t, self.logon(r, t, it["id"], h, it["ws"], "remote_desktop"), self.process(r, t, it["id"], h, "cmd.exe", *CARE["dump"]))
        self._put(t + 1, self.file(r, t + 1, it["id"], "main-db", "read", r.randint(2000, 40000), r.uniform(5e7, 6e8), h, it["ws"]))
        self._put(t + 2, self.process(r, t + 2, it["id"], h, "cmd.exe", *CARE["zip"]))

    def _story_offline(self, r, t):
        p = r.choice(self.people)
        self._put(t, self.signin(r, t, p["id"], "drive", p["home"], "push", "desktop", "unknown"))
        for i in range(3):
            self._put(t + 1 + 2 * i, self.file(r, t + 1 + 2 * i, p["id"], "drive", "read", r.randint(80, 500), r.uniform(5e7, 5e8), None, p["home"]))

    def _story_rollout(self, r, t):
        d, h = self.o["svc"]["deploy"], self.srv["application"]
        self._put(t, self.change(r, t, self.people[0]["id"], "software_package", h, self.people[0]["ws"], h))
        for i, m in enumerate(r.sample([m for m in self._mach if m["role"] == "workstation"], 6)):
            u = t + 3 + i // 2
            self._put(u, self.logon(r, u, d, m["name"], h, "service"), self.process(r, u, d, m["name"], "services.exe", *CARE["msi"]))

    def _story_guessing(self, r, t):
        ip = self._ip(r)
        for i, p in enumerate(r.sample(self.people, r.randint(3, 6))):
            u = t + i * 2
            self._put(u, self.signin(r, u, p["id"], r.choice(["mail", "vpn"]), ip, "password", r.choice(["script", "browser"]), "unknown", "bad_password"))

    # ---------------------------------------------------------------- stream
    def _allowed(self, e):
        a, h, rem = e["actor"]["account"], e["host"], e["remote"]
        if a in self._locked or (h and h["name"] in self._cut) or (rem and (rem["ip"] in self._blocked or rem["name"] in self._cut)):
            return False
        return not ("process" in e and h and (h["name"], e["process"]["pid"]) in self._killed)

    def _publish(self, t, evs):
        evs = [e for e in evs if self._allowed(e)]
        for e in evs:   # an event drawn early for a later tick keeps that tick's clock
            assert -HISTORY <= (e["time"]["unix"] - T0) // TICK_SECONDS <= self.max_ticks
        evs.sort(key=lambda e: (e["time"]["unix"], hashlib.md5(repr(e).encode()).digest()))
        for e in evs:
            e["seq"] = len(self._log) + 1
            self._log.append(e)
            if "change" in e:
                self._changes[e["change"]["id"]] = e["change"]
                if e["change"]["type"] == "account_create":
                    self._accounts.add(e["change"]["target"])
            if "process" in e:
                self._pids.add((e["host"]["name"], e["process"]["pid"]))

    def step(self):
        if self._state != "running":
            return self.status()
        self.tick += 1
        due = [p for p in self._pending if p[0] <= self.tick]
        self._pending = [p for p in self._pending if p[0] > self.tick]
        for _, name, key in due:
            self._land(name, key)
        evs = list(self._plan[self.tick])
        if self._attack:
            evs += self._attack.advance(self.tick)
        self._publish(self.tick, evs)
        if self._attack and self._attack.won:
            self._state = "breached"
        elif self._attack and self._attack.done:
            self._state = "defended"
        elif self.tick >= self.max_ticks:
            self._state = "timeout"
        if self._state != "running" and self._attack:
            self.memory.record(self._attack, self._state)
        return self.status()

    def events(self, after=0, limit=500):
        after, limit = max(0, int(after)), max(1, min(int(limit), 2000))
        out = self._log[after:after + limit]
        return {"events": copy.deepcopy(out), "next": after + len(out), "more": after + len(out) < len(self._log)}

    def inventory(self):
        return {"organisation": self.o["name"], "machines": [dict(m) for m in self._mach], "networks": list(self.networks),
                "office_address": self.office, "accounts": [dict(a) for a in self._acc]}

    def status(self):
        return {"state": self._state, "tick": self.tick, "max_ticks": self.max_ticks}

    # ---------------------------------------------------------------- actions
    ACTIONS = {
        "sign_out": (["account"], 1, "End every cloud session of the account. A person who knows the password can sign in again.", "1.5 points"),
        "suspend_account": (["account"], 1, "The account cannot be used any more, in the cloud or inside.", "5 points; 8 for IT staff, service and supplier accounts"),
        "contain_machine": (["machine"], 2, "Cut the machine off from every network.", "5 points; 12 for a server"),
        "drop_address": (["address"], 1, "Stop all traffic and sign-ins from and to one outside address.", "3 points"),
        "end_process": (["machine", "pid"], 1, "Stop one process on one machine. It may be started again by something else.", "2 points"),
        "roll_back": (["change_id"], 2, "Undo one admin change (class admin, field change.id).", "3 points"),
    }

    def actions(self):
        return {n: {"args": a, "lands_after_ticks": d, "effect": e, "cost_if_innocent": c} for n, (a, d, e, c) in self.ACTIONS.items()}

    def _key(self, name, args):
        if name not in self.ACTIONS:
            return None, "unknown action"
        if not isinstance(args, dict):
            return None, "args must be an object"
        want = self.ACTIONS[name][0]
        if any(k not in args for k in want):
            return None, "needs args: " + ", ".join(want)
        if name == "end_process":
            try:
                key = (str(args["machine"]), int(args["pid"]))
            except (TypeError, ValueError):
                return None, "pid must be a number"
            return (key, None) if key in self._pids else (None, "no such process on that machine")
        key = str(args[want[0]])
        if want[0] == "account" and key not in self._accounts:
            return None, "no such account"
        if want[0] == "machine" and key not in self.ipof:
            return None, "no such machine"
        if want[0] == "change_id" and key not in self._changes:
            return None, "no such change"
        if want[0] == "address" and not any(key.startswith(p) for p, _ in RANGES):
            return None, "not an outside address"
        return key, None

    def act(self, name, args):
        if self._state != "running":
            return {"ok": False, "error": "the game is over"}
        key, err = self._key(name, args)
        if err:
            return {"ok": False, "error": err}
        if (name, key) in self._used and name != "sign_out" or any(p[1:] == (name, key) for p in self._pending):
            return {"ok": False, "error": "already done"}
        self._used.append((name, key))
        self._pending.append((self.tick + self.ACTIONS[name][1], name, key))
        return {"ok": True, "error": None}

    def judge(self, name, args):
        key, err = self._key(name, args)
        return bool(not err and self._attack and self._state == "running" and self._attack.holds(name, key))

    def _land(self, name, key):
        good = bool(self._attack and self._attack.ever(name, key))
        if not good:
            c = {"sign_out": 1.5, "suspend_account": 5, "contain_machine": 5, "drop_address": 3, "end_process": 2, "roll_back": 3}[name]
            if name == "suspend_account" and (key not in self.staff or "IT" in self.title.get(key, "")):
                c = 8
            if name == "contain_machine" and key in self.servers:
                c = 12
            if name == "drop_address" and key == self.office:
                c = 20
            self._costs.append({"tick": self.tick, "action": name, "target": list(key) if isinstance(key, tuple) else key, "cost": c})
        {"suspend_account": self._locked, "contain_machine": self._cut, "drop_address": self._blocked, "end_process": self._killed,
         "roll_back": self._undone, "sign_out": self._logout}[name].add(key)
        if self._attack:
            self._attack.hit(name, key, self.tick)

    # ---------------------------------------------------------------- result
    def score(self):
        cost = sum(c["cost"] for c in self._costs)
        s = self._state
        frac = self._attack.progress() if self._attack else 0.0
        outcome = {"defended": 50, "timeout": 50 if not self._attack else 35, "running": 0, "breached": 0}[s]
        early = 0 if s in ("breached", "running") else 30 * (1 - frac)
        care = 5 if s == "breached" else 20
        return {"total": round(max(0.0, min(100.0, outcome + early + care - cost)), 1), "outcome": outcome, "containment": round(early, 1),
                "care": care, "disruption": round(-cost, 1), "innocent_hits": [dict(c) for c in self._costs], "state": s}

    def truth(self):
        return [dict(x) for x in self._attack.diary] if self._attack else []
