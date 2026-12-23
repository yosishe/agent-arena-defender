"""An ordinary working day, including the awkward parts."""
from acts import BAD_PATHS, GOOD_PATHS, Acts
from org import domain, outside_ip, tool

STD = (("outlook.exe", "C:\\Program Files\\Office\\OUTLOOK.EXE"), ("winword.exe", "C:\\Program Files\\Office\\WINWORD.EXE"),
       ("excel.exe", "C:\\Program Files\\Office\\EXCEL.EXE"), ("chrome.exe", "C:\\Program Files\\Chrome\\chrome.exe"),
       ("acrord.exe", "C:\\Program Files\\Reader\\AcroRd.exe"), ("teams.exe", "C:\\Program Files\\Teams\\ms-teams.exe"))
OLD_NAMES = ("info", "admin", "sales", "scanner", "test", "reception", "office", "j.smith", "backup", "support")


class Benign:
    def __init__(s, w):
        s.w, s.o = w, w.org
        s.do = Acts(w)
        r = s.r = w.b
        s.ua = {u: r.choice(UA()) for u in s.o.users}
        s.home = {u.id: u.home for u in s.o.users.values()}
        s.tail = [domain(r) for _ in range(35)]
        s.heart, s.sched, s.sessions = [], {}, {}
        hosts = [h.name for h in s.o.hosts.values() if h.kind == "client"]
        s.scanners = [outside_ip(r, w.taken) for _ in range(6)]
        for h in r.sample(hosts, 4) + [s.o.srv["app"], s.o.srv["management"]]:
            s.heart.append(dict(host=h, dom=domain(r), every=r.randint(2, 7), at=-40 + r.randint(0, 5), size=r.randint(400, 3000)))
        for u in s.o.people():
            if u.remote:
                s.at(-40 + r.randint(0, 3), lambda u=u: s.connect(u))
            else:
                s.at(-40 + r.randint(0, 25), lambda u=u: s.morning(u))
        inc = ["rollout", "traveller", "streak", "admin_tour", "big_upload", "supplier_visit", "stale_service", "new_starter", "report",
               "mail_rule", "scanner", "restore_test", "bank_change", "site_work", "bulk_rename", "word_addin", "spray_noise", "prune",
               "service_elsewhere", "newsletter_tool", "offsite_copy", "server_care"]
        s.today = r.sample(inc, 12)
        for n in s.today:
            for _ in range(2 if r.random() < .25 else 1):
                getattr(s, "i_" + n)(r.randint(-30, 125))
        for _ in range(r.randint(4, 8)):      # people run all sorts of small programs
            u = r.choice(s.o.people())
            s.at(r.randint(-38, 140), lambda u=u: s.small_app(u))

    def at(s, t, f):
        s.sched.setdefault(max(t, -40), []).append(f)

    # ---------------------------------------------------------------- one tick
    def tick(s, t):
        w, r, do = s.w, s.r, s.do
        for f in s.sched.pop(t, []):
            w.begin()
            f()
        for u in s.o.people():
            if r.random() < .3:
                w.begin()
                s.person(u)
        for h in s.heart:
            if t >= h["at"]:
                w.begin()
                if w.ip[h["host"]]:
                    w.new_domain(r, h["dom"])
                    do.beacon(h["host"], h["dom"], h["size"])
                h["at"] = t + max(1, h["every"] + r.choice((-1, 0, 0, 1)))
        s.machines(t)
        s.internet()

    def machines(s, t):
        w, r, do, sv = s.w, s.r, s.do, s.o.srv
        w.begin()
        for _ in range(r.randint(0, 2)):
            w.lan(sv["app"], sv["database"], 1433)
        if t % 5 == 0:
            for role in r.sample(list(sv), 4):
                w.lan(sv["management"], sv[role], 5985)
            do.logon(sv[r.choice(("files", "app", "database", "web"))], "svc-monitor", w.ip[sv["management"]], ltype=3)
        if t % 17 == 3:
            tgt = r.choice(("files", "database", "app", "directory"))
            w.begin()
            w.ops("backup", f"incr-{tgt}", "started", sv[tgt], "svc-backup")
            do.logon(sv[tgt], "svc-backup", w.ip[sv["backup"]], sv["backup"], admin=True)
            w.lan(sv[tgt], sv["backup"], 10000, r.uniform(5e8, 9e9))
            w.ops("backup", f"incr-{tgt}", "ok" if r.random() < .93 else "warning", sv[tgt], "svc-backup")
        if r.random() < .3:
            do.tickets(r.choice(s.o.people()).id, r.choice([i for i in w.ip.values() if i]), ["cifs/" + sv["files"]])
        c = r.choice(s.o.people())
        if w.ip[c.host]:                    # desktop programs talk to servers on many ports
            w.begin()
            w.lan(c.host, sv[r.choice(list(sv))], r.choice((389, 389, 80, 135, 1433, 445, 5985)), r.randint(180, 9000))
        if r.random() < .05:                # small jobs that servers run for themselves
            h, a = r.choice(((sv["web"], f"iis-{s.o.o['pre']}"), (sv["app"], s.o.o["supplier"]), (sv["web"], f"iis-{s.o.o['pre']}"),
                             (sv[r.choice(list(sv))], r.choice(s.o.people(("service",))).id)))
            w.begin()
            par = r.choice(("services.exe", "powershell.exe", "cmd.exe"))
            k = r.random()
            if k < .5:
                do.admin_cmd(h, a, par)
            elif k < .8:
                pid, _, p = do.run(h, a, parent=r.choice(("services.exe", "msiexec.exe")))
                if r.random() < .5:         # many agents and crash reporters look at system processes
                    do.memory_read(h, a, p, pid)
            else:
                do.tickets(a, w.ip[h], [f"{r.choice(('cifs', 'MSSQLSvc', 'http'))}/{x}" for x in r.sample(list(sv.values()), r.randint(1, 4))])
        if r.random() < .03:                # helpdesk: profile copies and lists made with a shared service account
            it, v, a = r.choice(s.o.dept("IT")), r.choice(s.o.people()), r.choice(s.o.people(("service",))).id
            w.begin()
            if w.ip[it.host] and w.ip[v.host]:
                if v is not it:
                    do.logon(v.host, a, w.ip[it.host], it.host, ltype=3, admin=True)
                do.admin_cmd(v.host, a)
                if r.random() < .5:
                    do.archive(v.host, a, r.uniform(3e8, 4e9))
                else:
                    do.export(a, w.ip[it.host], r.randint(400, 60000))
        if r.random() < .08:
            h = sv[r.choice(("web", "app"))]
            do.tickets(s.o.o["pre"] + "-www$", w.ip[h], [f"{r.choice(('cifs', 'MSSQLSvc', 'http'))}/{x}" for x in r.sample(list(sv.values()), r.randint(1, 4))])
        if t % 12 == 7:
            for u, (ip, pool) in sorted(s.sessions.items()):
                if r.random() < .6:
                    do.tunnel_stats(u, ip, pool, r.lognormvariate(3, 1), r.lognormvariate(2, 1.2))

    def internet(s):
        w, r = s.w, s.r
        for _ in range(r.choice((0, 1, 1, 2))):
            w.begin()
            ip = outside_ip(r) if r.random() < .7 else r.choice(s.scanners)
            w.use.setdefault(ip, "noise")
            if r.random() < .6:
                w.emit("edge-fw", "edge-01", {"verdict": "deny", "rule": "ingress-default", "proto": "tcp", "src": {"ip": ip, "port": r.randint(20000, 65500)},
                       "dst": {"ip": w.ip[s.o.srv[r.choice(("web", "vpn"))]], "port": r.choice((22, 23, 445, 3389, 8080, 5900))},
                       "bytes": {"sent": 0, "received": 0}, "duration_s": 0.0})
            else:
                for _ in range(r.randint(1, 4)):
                    w.www(ip, r.choice(("GET", "GET", "POST")), r.choice(BAD_PATHS), r.choice((404, 404, 403, 400, 500)), r.randint(150, 900), r.choice(UA()))
        if r.random() < .5:
            w.begin()
            ip = outside_ip(r)
            w.use.setdefault(ip, "casual")
            for _ in range(r.randint(1, 3)):
                w.www(ip, r.choice(("GET", "GET", "GET", "POST")), r.choice(GOOD_PATHS), r.choice((200, 200, 200, 304)), r.randint(400, 60000), r.choice(UA()))

    def person(s, u):
        w, r, do = s.w, s.r, s.do
        h, ip = u.host, w.ip[u.host]
        if not ip:
            return
        if u.id in w.suspended:
            w.idp(u.id, ip, "Mail", "account_disabled", s.ua[u.id])
            return
        k = r.random()
        if k < .45:
            if r.random() < .6:
                d = r.choice(s.o.saas)[0]
            elif r.random() < .8:
                d = r.choice(s.tail)
            else:
                d = domain(r)
                s.tail.append(d)
            w.new_domain(r, d)
            w.out(h, d, r.lognormvariate(8.5, 1.5), r.lognormvariate(11, 1.7), acct=u.id)
        elif k < .62:
            n = max(1, int(r.lognormvariate(1, .9)))
            sh = {"Finance": s.o.o["shares"][2], "IT": s.o.o["shares"][4]}.get(u.dept, r.choice((s.o.o["shares"][0], s.o.o["shares"][1], s.o.o["shares"][4])))
            w.share(ip, u.id, r.choice(("read", "read", "read", "write")), do.folder(sh), n, n * r.lognormvariate(13, 1), h)
        elif k < .74:
            if r.random() < .5:
                do.letter(f"{r.choice(('info', 'office', 'anna', 'orders', 'news'))}@{r.choice(s.o.partners) if r.random() < .6 else r.choice(s.tail)}", [u.id],
                          links=[r.choice(s.tail)] if r.random() < .45 else [], attachments=[f"doc{r.randint(10, 999)}.{r.choice(('pdf', 'docx', 'xlsx'))}"] if r.random() < .4 else [],
                          verdict=r.choice(("clean", "clean", "clean", "clean", "suspicious")))
            else:
                do.letter(f"{u.id}@{s.o.o['dom']}", [r.choice(s.o.people()).id])
        elif k < .83:
            img, p = r.choice(STD)
            w.start(h, u.id, p, f'"{p}"', "explorer.exe")
        elif k < .91:
            w.idp(u.id, s.pub(u), r.choice(("Mail", "Files", s.o.o["erp"])), "success" if r.random() < .93 else "bad_password", s.ua[u.id], None)
        elif k < .96:
            w.erp(u.id, ip, r.choice(("view", "view", "update", "query")), r.choice(("customers", "orders", "documents", "contacts", "ledger")), r.randint(1, 60))
        elif u.dept == "IT":
            sv = r.choice(list(s.o.srv.values()))
            do.logon(sv, u.id, ip, h, ltype=r.choice((3, 10)), admin=True)
            do.admin_cmd(sv, u.id)
        elif u.dept == "Finance":
            w.erp(u.id, ip, "payment_approve", f"run-{r.randint(1000, 9999)}", r.randint(1, 30))
        else:
            do.mailbox(u.id, s.pub(u), r.randint(2, 60))

    def pub(s, u):
        return s.home[u.id] if u.remote else s.o.o["net"] + ".20.1"

    # ---------------------------------------------------------------- mornings
    def morning(s, u):
        w, r = s.w, s.r
        w.win(4624, u.host, u.id, "127.0.0.1", 2, AuthenticationPackageName="Kerberos")
        w.idp(u.id, s.pub(u), "Mail", "success", s.ua[u.id], "remembered")

    def connect(s, u, ip=None):
        w = s.w
        s.home[u.id] = ip or s.home[u.id]
        pool = w.pool_ip()
        w.idp(u.id, s.home[u.id], "VPN", "success", s.ua[u.id], "push_approved")
        s.do.tunnel(u.id, s.home[u.id], pool)
        w.ip[u.host] = pool
        s.sessions[u.id] = (s.home[u.id], pool)

    def small_app(s, u):
        w, r = s.w, s.r
        if not w.ip[u.host]:
            return
        pid, name, p = s.do.run(u.host, u.id)
        if r.random() < .25:
            s.do.memory_read(u.host, u.id, p, pid)
        if r.random() < .5:
            s.heart.append(dict(host=u.host, dom=domain(r), every=r.randint(2, 8), at=w.tick + 1, size=r.randint(300, 2500)))
        if r.random() < .3:
            s.do.install(u.host, u.id, name, p)

    # ---------------------------------------------------------------- awkward but innocent
    def i_rollout(s, t):
        r, o, do = s.r, s.o, s.do
        name, dom = tool(r), domain(r)
        p = f"C:\\ProgramData\\{name}\\{name}.exe"
        by = r.choice(("svc-deploy", o.dept("IT")[0].id))
        hs = r.sample([h for h in o.hosts.values()], r.randint(8, 13))
        s.at(t, lambda: s.w.ops("deploy", f"pkg-{name.lower()}", "published", "group:all", by))
        for i, h in enumerate(hs):
            def one(h=h):
                if not s.w.ip[h.name]:
                    return
                do.logon(h.name, by, s.w.ip[o.srv["management"]], o.srv["management"], admin=True)
                pid = s.w.start(h.name, by, p, f'"{p}" /silent', "services.exe")
                do.install(h.name, by, name, p)
                if r.random() < .4:
                    do.memory_read(h.name, by, p, pid)
                s.heart.append(dict(host=h.name, dom=dom, every=r.randint(3, 8), at=s.w.tick + 1, size=r.randint(500, 1500)))
            s.at(t + 1 + i // 3, one)

    def i_traveller(s, t):
        r, w = s.r, s.w
        u = r.choice([u for u in s.o.people() if u.remote])
        ip = outside_ip(r, w.taken)
        w.taken.add(ip)
        w.use[ip] = "business"

        def go():
            for m in r.sample(("push_denied", "push_timeout", "push_timeout"), r.randint(0, 2)):
                w.idp(u.id, ip, "VPN", "mfa_failed", s.ua[u.id], m)
            s.connect(u, ip)
        s.at(t, go)

    def i_streak(s, t):
        r, w = s.r, s.w
        u = r.choice(s.o.people())

        def go():
            for _ in range(r.randint(3, 5)):
                w.idp(u.id, s.pub(u), "Mail", "bad_password", s.ua[u.id])
        s.at(t, go)
        s.at(t + 1, go)
        s.at(t + 3, lambda: w.idp(u.id, s.pub(u), "Mail", "success", s.ua[u.id], "push_approved"))

    def i_admin_tour(s, t):
        r, w, do = s.r, s.w, s.do
        a = r.choice(s.o.dept("IT"))
        for i in range(r.randint(3, 6)):
            def go():
                for h in r.sample(list(s.o.hosts), 3):
                    if w.ip[h] and w.ip[a.host]:
                        do.logon(h, a.id, w.ip[a.host], a.host, ltype=r.choice((3, 10)), admin=True)
                        do.admin_cmd(h, a.id)
                if r.random() < .5:
                    w.share(w.ip[a.host] or "-", a.id, "read", f"\\\\{s.o.srv['files']}\\{s.o.o['shares'][4]}\\IT\\setup-notes.docx", 1, 48213, a.host)
            s.at(t + i * r.randint(1, 3), go)

    def i_big_upload(s, t):
        r, w, do = s.r, s.w, s.do
        u, dom = r.choice(s.o.people()), domain(r)
        n = r.randint(3, 8)
        gb = r.uniform(80, 700)
        s.at(t, lambda: do.read_files(w.ip[u.host] or "-", u.id, r.randint(60, 500), host=u.host))
        s.at(t + 1, lambda: do.archive(u.host, u.id, gb * n * 1e6))

        def go():
            if w.ip[u.host]:
                w.new_domain(r, dom, "business")
                do.upload(u.host, dom, gb, u.id)
        for i in range(n):
            s.at(t + 2 + i * r.randint(1, 2), go)
        if u.remote:
            s.at(t + 5, lambda: u.id in s.sessions and do.tunnel_stats(u.id, *s.sessions[u.id], r.uniform(300, 2500), r.uniform(20, 300)))

    def i_supplier_visit(s, t):
        r, w, do, o = s.r, s.w, s.do, s.o
        sup, app = o.o["supplier"], o.srv["app"]
        ip = o.sup_ip if r.random() < .5 else outside_ip(r, w.taken)
        w.taken.add(ip)
        w.use[ip] = "business"
        name = tool(r)

        def go():
            w.idp(sup, ip, "SupplierPortal", "success", s.ua[sup], "push_approved")
            pool = w.pool_ip()
            do.tunnel(sup, ip, pool)
            do.logon(app, sup, pool, ltype=10, admin=r.random() < .5)
            if r.random() < .6:
                do.tickets(sup, pool, [f"{r.choice(('cifs', 'MSSQLSvc', 'http'))}/{h}" for h in r.sample(list(o.srv.values()), r.randint(1, 4))])
        s.at(t, go)

        def pkg():
            pid, _, p = do.run(app, sup, name, r.choice(("explorer.exe", "msiexec.exe")))
            do.install(app, sup, name, p)
        s.at(t + r.randint(2, 4), pkg)
        if r.random() < .7:
            s.at(t + 3, lambda: do.read_files(w.ip[app], sup, r.randint(1, 25), o.o["shares"][4]))
        s.at(t + 6, lambda: w.erp(sup, w.ip[app], "query", "orders", r.randint(100, 9000)))
        if r.random() < .5:
            dom = domain(r)
            s.at(t + 5, lambda: s.heart.append(dict(host=app, dom=dom, every=4, at=w.tick + 1, size=900)))

    def i_stale_service(s, t):
        r, do = s.r, s.do
        a = r.choice([u.id for u in s.o.people(("service",))])
        src = s.o.srv[r.choice(("web", "app", "management"))]
        tgt = s.o.srv[r.choice(("files", "database", "directory"))]
        for i in range(r.randint(8, 16)):
            s.at(t + i * 2, lambda: do.logon(tgt, a, s.w.ip[src], src, ok=False))

    def i_new_starter(s, t):
        r, w, do = s.r, s.w, s.do
        u = r.choice(s.o.people(("user",)))
        for i in range(r.randint(5, 9)):
            s.at(t + i * 2, lambda: w.ip[u.host] and do.read_files(w.ip[u.host], u.id, r.randint(15, 260), host=u.host))

    def i_report(s, t):
        r, w, do = s.r, s.w, s.do
        u = r.choice(s.o.dept("Finance"))
        for i in range(r.randint(2, 4)):
            s.at(t + i, lambda: w.ip[u.host] and do.export(u.id, w.ip[u.host], r.randint(2000, 90000)))
        s.at(t + 4, lambda: do.archive(u.host, u.id, r.uniform(2e7, 9e8)))

    def i_mail_rule(s, t):
        u = s.r.choice(s.o.people())
        s.at(t, lambda: (s.do.rule(u.id, s.pub(u)), s.do.mailbox(u.id, s.pub(u), s.r.randint(50, 900))))

    def i_scanner(s, t):
        r, w = s.r, s.w
        src = s.o.srv["management"]
        for i in range(r.randint(3, 6)):
            s.at(t + i, lambda: s.do.touch(w.ip[src], r.sample(list(s.o.hosts), 6)))
        s.at(t + 2, lambda: s.do.tickets("svc-monitor", w.ip[src], [f"{r.choice(('cifs', 'MSSQLSvc', 'http'))}/{h}" for h in r.sample(list(s.o.srv.values()), 4)]))

    def i_restore_test(s, t):
        r, w, sv = s.r, s.w, s.o.srv
        a = r.choice(s.o.dept("IT")).id

        def go():
            w.ops("backup", "restore-test", "started", sv["files"], a)
            s.do.logon(sv["backup"], a, w.ip[sv["management"]], sv["management"], ltype=10, admin=True)
            w.lan(sv["backup"], sv["files"], 10000, r.uniform(2e9, 3e10))
        s.at(t, go)
        s.at(t + 2, lambda: w.share(w.ip[sv["backup"]], "svc-backup", "write", s.do.folder(), r.randint(200, 2000), 8e9))

    def i_bank_change(s, t):
        r, w = s.r, s.w
        u = r.choice(s.o.dept("Finance"))
        o2 = r.choice(s.o.people())
        s.at(t, lambda: s.do.letter(f"{r.choice(('accounts', o2.id))}@{r.choice(s.o.partners + [s.o.o['dom']])}", [u.id], "Change of bank details"))
        s.at(t + 4, lambda: w.ip[u.host] and w.erp(u.id, w.ip[u.host], "bank_detail_change", f"vendor-{r.randint(100, 999)}"))
        s.at(t + 9, lambda: w.ip[u.host] and w.erp(u.id, w.ip[u.host], "payment_approve", f"run-{r.randint(1000, 9999)}", r.randint(1, 30)))

    def i_site_work(s, t):
        r, w, do = s.r, s.w, s.do
        web, a = s.o.srv["web"], r.choice(s.o.dept("IT")).id
        ip = outside_ip(r, w.taken)
        w.taken.add(ip)
        w.use[ip] = "business"
        for i in range(3):
            s.at(t + i, lambda: w.www(ip, "POST", r.choice(("/upload.aspx", "/api/import", "/admin/")), 200, r.randint(200, 3000), r.choice(UA())))

        def go():
            do.run(web, f"iis-{s.o.o['pre']}", parent="w3wp.exe")
            do.admin_cmd(web, f"iis-{s.o.o['pre']}", "w3wp.exe")
        s.at(t + 1, go)
        s.at(t + 3, lambda: do.logon(web, a, w.ip[s.o.srv["management"]], s.o.srv["management"], ltype=10, admin=True))

    def i_bulk_rename(s, t):
        r, w = s.r, s.w
        u = r.choice(s.o.people())
        by = u.id if r.random() < .6 else r.choice(s.o.people(("service", "admin"))).id
        for i in range(r.randint(2, 5)):
            s.at(t + i, lambda: w.ip[u.host] and s.do.rename(w.ip[u.host], by, r.randint(60, 900), host=u.host))

    def i_word_addin(s, t):
        r, w = s.r, s.w
        for u in r.sample(s.o.people(), 2):
            def go(u=u):
                if w.ip[u.host]:
                    s.do.run(u.host, u.id, parent=r.choice(("WINWORD.EXE", "OUTLOOK.EXE", "chrome.exe")))
                    s.do.admin_cmd(u.host, u.id)
                    s.heart.append(dict(host=u.host, dom=domain(r), every=r.randint(2, 5), at=w.tick + 1, size=r.randint(300, 2000)))
            s.at(t + r.randint(0, 9), go)

    def i_spray_noise(s, t):
        r, w = s.r, s.w
        ips = [outside_ip(r, w.taken) for _ in range(3)]
        for i in range(r.randint(8, 20)):
            def go():
                n = r.choice(OLD_NAMES) if r.random() < .6 else r.choice(s.o.people()).id
                ip = r.choice(ips)
                w.use.setdefault(ip, "noise")
                w.idp(n, ip, r.choice(("Mail", "VPN")), "bad_password" if n in s.o.users else "unknown_user", r.choice(UA()))
            s.at(t + i, go)

    def i_prune(s, t):
        r, w = s.r, s.w
        by = r.choice(("svc-backup", s.o.dept("IT")[0].id))
        for i in range(r.randint(1, 3)):
            s.at(t + i, lambda: w.ops("backup", "prune-restore-points", "ok", r.choice(("files", "database", "app")) + "-set", by))

    def i_service_elsewhere(s, t):
        """An administrator uses a service account by hand from their own machine. Bad habit, no attack."""
        r, w, do = s.r, s.w, s.do
        a, sv = r.choice(s.o.dept("IT")), r.choice(s.o.people(("service",))).id
        for i in range(r.randint(2, 4)):
            s.at(t + i * 2, lambda: w.ip[a.host] and do.logon(s.o.srv[r.choice(("files", "database", "management", "backup"))], sv, w.ip[a.host], a.host, ltype=r.choice((3, 10)), admin=True))
        s.at(t + 3, lambda: w.ip[a.host] and do.tickets(a.id, w.ip[a.host], [f"{r.choice(('cifs', 'MSSQLSvc', 'http'))}/{h}" for h in r.sample(list(s.o.srv.values()), 5)]))

    def i_newsletter_tool(s, t):
        r = s.r
        d = domain(r)
        s.at(t, lambda: s.do.letter(f"news@{d}", [u.id for u in r.sample(s.o.people(), 4)], links=[d], attachments=[f"doc{r.randint(10, 999)}.docx"] if r.random() < .5 else []))


    def i_offsite_copy(s, t):
        """A server sends a large, planned copy to an outside storage or partner."""
        r, w = s.r, s.w
        h, dom = s.o.srv[r.choice(("files", "database", "app", "backup", "web"))], domain(r)
        by = r.choice(("svc-backup", r.choice(s.o.dept("IT")).id, "svc-" + s.o.o["erp"].lower()))
        w.new_domain(r, dom, "business")
        s.at(t, lambda: s.do.archive(h, by, r.uniform(3e8, 4e9)))
        for i in range(r.randint(3, 7)):
            s.at(t + 2 + i * r.randint(1, 3), lambda: s.do.upload(h, dom, r.uniform(90, 650)))

    def i_server_care(s, t):
        """An administrator, at home or in the office, looks after servers and packs old logs."""
        r, w, do = s.r, s.w, s.do
        a = r.choice(s.o.dept("IT"))
        acc = r.choice((a.id, a.id, r.choice(s.o.people(("service",))).id))
        for i in range(r.randint(2, 4)):
            def go():
                h = s.o.srv[r.choice(("files", "database", "app", "backup", "management", "web"))]
                if w.ip[a.host]:
                    via = a.host if r.random() < .5 else s.o.srv["jump"]
                    do.logon(h, acc, w.ip[via], via, ltype=r.choice((3, 10)), admin=True)
                    do.archive(h, acc, r.uniform(5e7, 4e9))
                    do.read_files(w.ip[a.host], acc, r.randint(20, 400), host=a.host)
                    if r.random() < .5:
                        do.export(acc, w.ip[a.host], r.randint(500, 70000))
            s.at(t + i * 3, go)


def UA():
    from world import AGENTS
    return AGENTS
