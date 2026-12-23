"""Organisations: people, machines, accounts, outside services. Stable per org number."""
import random

RANGES = ("192.0.2.", "198.51.100.", "203.0.113.", "198.18")

FIRST = """Maud Teodor Ines Kasper Lior Priya Owen Salma Bruno Greta Hamid Noor Felix Oona Rafael Tamsin Jonas
Yael Dmitri Aoife Luca Mirela Kofi Sunniva Anton Leila Piotr Esme Goran Hanne Idris Paloma Stellan Vera Wim Zofia
Amos Birgit Cato Delia""".split()
LAST = """Arkwright Bellweather Castellan Dunmore Eklund Farrow Grady Holloway Ibsen Jarvis Kestrel Lindqvist Marsh
Novak Okafor Pryce Quill Rosen Sandoval Thorne Underhill Vance Whitlock Yardley Zeller Amsel Brandt Coyle Drury Emmett
Fenn Garrick Hobbs Iveson Joyce Kerr Lomax Moreno Nash Orme""".split()

W1 = """amber north blue swift cedar bright river stone cloud paper open quiet metro prime union copper field harbour
solar pixel iron linen velvet echo orbit maple delta summit cobalt raven""".split()
W2 = """desk ledger stream works press hub notes board mark point loop cast vault share metrics fonts maps parts forms
grid relay post pack trace base mill print track house line""".split()
TLD = ("example", "example.com", "example.net", "example.org", "test")
T1 = """Sync Print Media Update Doc Cloud Link Asset Audio Team Page Form Time Report Font Scan Data Quick Net Color""".split()
T2 = """Helper Agent Service Host Bridge Tray Runner Assist Launcher Connector Monitor Broker""".split()

ORGS = {
 1: dict(name="Harrow & Pike Surveyors", industry="land surveying and structural engineering", dom="harrowpike.example",
         nt="HARROWPIKE", pre="hps", net="10.41", depts=("Survey", "Structures", "Finance", "Office", "IT"), n=19,
         login=lambda f, l: f"{f}.{l}", erp="Plumbline", supplier="tallis-cad",
         shares=("projects", "drawings", "finance", "hr", "common"), jewel="drawings",
         srv=("dc01", "fs01", "plumb-app", "plumb-db", "bkp01", "mgmt01", "www01", "vpn01", "jump01"), wk="ws", lt="lt"),
 2: dict(name="Marrowdale Animal Hospitals", industry="veterinary clinics", dom="marrowdale.example",
         nt="MARROW", pre="mah", net="10.77", depts=("Clinic", "Laboratory", "Reception", "Finance", "IT"), n=22,
         login=lambda f, l: f"{f[0]}{l}", erp="VetCase", supplier="labwave-support",
         shares=("records", "imaging", "accounts", "staff", "shared"), jewel="records",
         srv=("ad-1", "files-1", "vetcase-1", "vetcase-sql", "backup-1", "deploy-1", "web-1", "gate-1", "bastion-1"), wk="desk", lt="mob"),
 3: dict(name="Corvane Freight Forwarding", industry="logistics", dom="corvane.example",
         nt="CORVANE", pre="cff", net="10.12", depts=("Operations", "Customs", "Sales", "Finance", "IT"), n=16,
         login=lambda f, l: f"{l}{f[:2]}", erp="ManifestOne", supplier="portside-edi",
         shares=("shipments", "customs", "contracts", "people", "scratch"), jewel="contracts",
         srv=("CTRL", "STORE", "MANIFEST", "MANIFESTDB", "TAPE", "ORCH", "PORTAL", "EDGE", "HOP"), wk="pc", lt="nb"),
 4: dict(name="Wrenfield Educational Press", industry="publishing", dom="wrenfield.example",
         nt="WRENFIELD", pre="wep", net="10.203", depts=("Editorial", "Design", "Rights", "Finance", "IT"), n=17,
         login=lambda f, l: f"{f}{l[0]}", erp="Folio", supplier="inkworks-print",
         shares=("titles", "artwork", "royalties", "personnel", "transfer"), jewel="titles",
         srv=("dirsrv", "docsrv", "folio", "foliodb", "safe", "patch", "shop", "access", "step"), wk="st", lt="book"),
}
ROLES = ("directory", "files", "app", "database", "backup", "management", "web", "vpn", "jump")


def outside_ip(r, taken=()):
    while True:
        p = r.choice(RANGES)
        ip = p + str(r.randint(2, 254)) if p.endswith(".") else f"198.{r.choice((18, 19))}.{r.randint(0, 255)}.{r.randint(2, 254)}"
        if ip not in taken:
            return ip


def domain(r):
    d = r.choice(W1) + r.choice(("", "", "-")) + r.choice(W2) + "." + r.choice(TLD)
    return r.choice(("", "", "cdn.", "api.", "app.", "files.")) + d


def tool(r):
    return r.choice(T1) + r.choice(T2)


class User:
    def __init__(s, **k):
        s.__dict__.update(k)


class Host:
    def __init__(s, **k):
        s.__dict__.update(k)


class Org:
    def __init__(s, number=1):
        if number not in ORGS:
            raise ValueError("org must be 1, 2, 3 or 4")
        o = ORGS[number]
        r = random.Random(f"org-{number}")
        s.number, s.o = number, o
        s.taken = set()
        s.hosts, s.users, s.srv = {}, {}, {}
        net = o["net"]
        for i, (role, nm) in enumerate(zip(ROLES, o["srv"])):
            n = f"{o['pre']}-{nm}".lower()
            seg = 30 if role in ("web", "vpn") else 10
            h = Host(name=n, ip=f"{net}.{seg}.{11 + i * 3}", role=role, kind="server", owner=None, remote=False,
                     critical=role in ("directory", "files", "app", "database", "vpn"))
            s.hosts[n] = h
            s.srv[role] = n
        fs, ls = r.sample(FIRST, o["n"]), r.sample(LAST, o["n"])
        depts = o["depts"]
        used = set()
        for i in range(o["n"]):
            dept = "IT" if i < 2 else "Finance" if i < 5 else r.choice([d for d in depts if d not in ("IT", "Finance")])
            acc = o["login"](fs[i], ls[i]).lower()
            while acc in used:
                acc += "2"
            used.add(acc)
            remote = i in (1, 4) or (i > 4 and r.random() < .3)
            hn = f"{o['pre']}-{o['lt'] if remote else o['wk']}{i + 3:02d}"
            ip = None if remote else f"{net}.20.{21 + i * 4 + r.randint(0, 2)}"
            home = outside_ip(r, s.taken)
            s.taken.add(home)
            s.users[acc] = User(id=acc, name=f"{fs[i]} {ls[i]}", dept=dept, host=hn, remote=remote, home=home,
                                kind="admin" if dept == "IT" else "user", title="IT administrator" if dept == "IT" else f"{dept} staff")
            s.hosts[hn] = Host(name=hn, ip=ip, role="laptop" if remote else "workstation", kind="client", owner=acc,
                               remote=remote, critical=False)
        for a, t in (("svc-backup", "backup jobs"), ("svc-deploy", "software deployment"),
                     ("svc-" + o["erp"].lower(), o["erp"] + " service"), ("svc-monitor", "monitoring")):
            s.users[a] = User(id=a, name=t, dept="Service", host=None, remote=False, home=None, kind="service", title=t)
        s.sup_ip = outside_ip(r, s.taken)
        s.taken.add(s.sup_ip)
        s.users[o["supplier"]] = User(id=o["supplier"], name=o["supplier"], dept="External", host=None, remote=True,
                                      home=s.sup_ip, kind="supplier", title=f"{o['erp']} supplier")
        s.saas = []
        while len(s.saas) < 13:
            d = domain(r)
            if d in dict(s.saas):
                continue
            ip = outside_ip(r, s.taken)
            s.taken.add(ip)
            s.saas.append((d, ip))
        s.partners = [r.choice(W1) + r.choice(W2) + ".example" for _ in range(7)]
        s.apps = {d: tool(r) for d in depts}

    def people(s, kind=("user", "admin")):
        return [u for u in s.users.values() if u.kind in kind]

    def dept(s, d):
        return [u for u in s.people() if u.dept == d]
