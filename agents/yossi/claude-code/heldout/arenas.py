"""SECOND HELD-OUT set of practice arenas. Opened on 22 December, after the one run in EXPERIMENTS.md
(43.7), so it no longer proves an improvement. Written by a session that had not seen the defender.

Four organisations and four attackers, k1..k4, with the public API, event format, actions and
scoring of shared/arena/sim.py. Everything here is a guess at what could turn up.

  k1  water utility.   Attacker: breaks the public web portal, works through the web service's own
      account, and heads for the pump controllers (sabotage, nothing is sent out). Shut out of the
      portal, it comes in through the maintenance supplier's remote door instead.
  k2  college.         Attacker: a member of staff, with their own login and their own desk, who
      collects records that are not their business. Shut out, they borrow a colleague's login on
      another machine and send smaller portions somewhere else.
  k3  parcel courier.  Attacker: a poisoned update that the trusted update server hands out to several
      machines; it sleeps, reports home, and one machine is picked to reach the parcel database.
      When its address is blocked it uses another and becomes slower.
  k4  hotel.           Attacker: a small device plugged in somewhere in the building, forgotten service
      accounts, and the directory server. Blocked, it changes its address and its network range.

Every factory takes (seed, delay=1, quiet=False). quiet=True is an ordinary day at the same
organisation: same people, machines, addresses and habits, other dice, and no attacker.

How far the attacker is still counts in five stages, so Result scores it the same way.
Right/wrong follows the first held-out set: anything the attacker has really used is a right
target, repeating a right action is not a wrong action, everything else is wrong.
"""
import random

from shared.arena.sim import STAGES, Simulation

COMMON = ["chrome.exe", "outlook.exe", "excel.exe", "teams.exe"]
NEWCOMERS = ["zoom_setup.exe", "acrobat.exe", "whatsapp.exe", "notepad++.exe", "vlc.exe", "winzip.exe",
             "printer_drv.exe", "spotify.exe"]
INSIDE = "10."


class Arena(Simulation):
    """Shared engine. Subclasses fill in the organisation, a normal tick, and the attacker."""
    NAME = ""
    STEPS = (3, 3, 3, 3, 3)      # attacker steps in each of the five stages
    GAPS = ([1],) * 5            # ticks between steps, one choice list per stage
    START = (3, 9)

    def __init__(self, seed=0, delay=1, quiet=False):
        super().__init__(seed=seed, delay=delay)
        self.quiet = quiet
        self.rng = random.Random(f"{self.NAME} organisation {seed}")
        self.mind = random.Random(f"{self.NAME} attacker {seed}")    # the attacker's own dice
        self.given = set()                # addresses already handed out
        self.partners = set()             # outside addresses the organisation depends on
        self.addr, self.host_of = {}, {}  # machine <-> its inside address
        self.usual, self.software = {}, {}    # person -> servers they work with / programs they run
        self.shared = []                  # accounts that are not one person
        self.attacker_ips, self.compromised_hosts, self.stolen_accounts = set(), set(), set()
        self.bad_hosts, self.bad_accounts, self.bad_programs = set(), set(), set()   # ever used by the attacker
        self.held = []                    # hosts it holds now, in the order it got them
        self.evil_events = []             # ground truth, for the checks only
        self.pool, self.drops, self.programs = [], [], []
        self.killed = set()               # programs the defender has stopped
        self.returning = False            # must find a way in again before it can go on
        self.careful = False              # it was noticed once
        self.setup()
        self.hosts = self.workstations + self.servers
        self.plan()
        self.malware = self.programs[0] if self.programs else ""
        self.attacker_ip = self.pool[0]
        self.exfil_ip = self.drops[0] if self.drops else ""
        self.next_tick = self.mind.randint(*self.START)
        self.rng = random.Random(f"{self.NAME} {'ordinary day' if quiet else 'game day'} {seed}")

    # ---------- building an organisation ----------
    def _outside_ip(self, r=None):
        r = r or self.rng
        while True:
            ip = f"{r.choice(['203.0.113', '198.51.100', '192.0.2'])}.{r.randint(2, 250)}"
            if ip not in self.given:
                self.given.add(ip)
                return ip

    def _inside_ip(self, prefix, r=None, low=2):
        r = r or self.rng
        while True:
            ip = f"{prefix}.{r.randint(low, 250)}"
            if ip not in self.given:
                self.given.add(ip)
                return ip

    def _machines(self, hosts, prefix):
        for h in hosts:
            self.addr[h] = self._inside_ip(prefix, low=11)
            self.host_of[self.addr[h]] = h

    def _people(self, users, desks):
        self.users = users
        self.desk = {u: desks[i % len(desks)] for i, u in enumerate(users)}
        self.ip = {u: self.addr[self.desk[u]] for u in users}

    # ---------- writing the log ----------
    def _silent(self, v):
        v = str(v)
        return (v[5:] if v.startswith("host:") else self.host_of.get(v)) in self.isolated_hosts

    def _ok(self, kind, **kw):
        """Normal activity. Things that were cut off are silent."""
        if (kw.get("host") in self.isolated_hosts or kw.get("dst_host") in self.isolated_hosts
                or kw.get("user") in self.disabled_accounts or kw.get("src_ip") in self.blocked_ips
                or kw.get("dst_ip") in self.blocked_ips or self._silent(kw.get("src_ip", ""))):
            return
        self._log(kind, **kw)

    def _evil(self, kind, **kw):
        """Attacker activity: same log format; also remembers what became a right target."""
        self._log(kind, **kw)
        self.evil_events.append(self.events[-1])
        if "user" in kw:
            self.bad_accounts.add(kw["user"])
        for ip in (kw.get("src_ip"), kw.get("dst_ip")):
            if ip and not ip.startswith("host:"):
                self.attacker_ips.add(ip)
        if self.malware and kw.get("name") == self.malware:
            self.bad_programs.add(self.malware)

    def _everyday(self, n):
        """The boring part of a tick: logins, visits to one's usual servers, programs, small uploads."""
        r = self.rng
        for _ in range(n):
            u, x = r.choice(self.users), r.random()
            pc = self.desk[u]
            server = r.choice(self.usual[u] if r.random() > 0.04 else self.servers)
            if x < 0.28:
                self._ok("auth", user=u, host=pc if r.random() < 0.75 else server, src_ip=self.ip[u], success=r.random() > 0.08)
            elif x < 0.55:
                self._ok("conn", src_ip=self.ip[u], dst_host=server, port=r.choice([443, 443, 445]))
            elif x < 0.85:
                self._ok("proc", host=pc, user=u, name=r.choice(self.software[u]))
            else:
                self._ok("transfer", host=pc, dst_ip=self.sync, bytes=r.randint(1_000, 900_000))
        if r.random() < 0.025:                              # somebody installs something
            u = r.choice(self.users)
            self._ok("proc", host=self.desk[u], user=u, name=r.choice(NEWCOMERS))

    def _forgot(self, user, host):
        for _ in range(self.rng.randint(2, 5)):
            self._ok("auth", user=user, host=host, src_ip=self.addr[host], success=False)
        self._ok("auth", user=user, host=host, src_ip=self.addr[host], success=True)

    # ---------- what the attacker holds ----------
    def _own(self, host, stay=False):
        self.compromised_hosts.add(host)
        self.bad_hosts.add(host)
        if host not in self.held:
            self.held.insert(0, host) if stay else self.held.append(host)
        self.foothold = self.held[-1]

    def _lose(self, host):
        """It no longer holds this machine. Goes on from the last one it still has, or needs a new way in."""
        self.compromised_hosts.discard(host)
        if host in self.held:
            self.held.remove(host)
            if self.held:
                self.foothold = self.held[-1]
            else:
                self.returning = True

    def _wait(self, ticks):
        self.next_tick = max(self.next_tick, self.tick + ticks)

    def _free(self, hosts):
        return [h for h in hosts if h not in self.isolated_hosts]

    def _works(self, *accounts):
        return [u for u in accounts if u not in self.disabled_accounts]

    # ---------- right, wrong, and what each action does ----------
    def correct(self, action, target):
        return target in {"block_ip": self.attacker_ips, "isolate_host": self.bad_hosts,
                          "disable_account": self.bad_accounts, "kill_process": self.bad_programs}[action]

    def _apply(self, action, target):
        right = self.correct(action, target)
        cut = {"block_ip": self.blocked_ips, "isolate_host": self.isolated_hosts,
               "disable_account": self.disabled_accounts, "kill_process": self.killed}[action]
        again = target in cut
        cut.add(target)
        if right:
            if not again:
                self._wait(2)                              # every loss makes it stop and think
                self.careful = True
                self._effect(action, target, True)
                if self.returning and not self.can_return():
                    self.stopped = True
            return
        self.false_positives += 1
        kind = {"isolate_host": "host", "disable_account": "account", "block_ip": "ip"}.get(action)
        if kind and (kind != "ip" or target in self.partners or target.startswith(INSIDE)):
            self.innocent_down.setdefault(f"{kind}:{target}", self.tick)

    def _effect(self, action, target, inside):
        if action == "block_ip":
            if target in self.drops:
                self.drops.remove(target)
                self._wait(3)
                self.lost_drop(target)
            if target in self.pool:
                self.pool.remove(target)
                self._wait(3)
                self.lost_line(target)
        elif action == "isolate_host":
            self._lose(target)
        elif action == "disable_account":
            self.stolen_accounts.discard(target)
            self.lost_account(target)
        elif action == "kill_process" and target == self.malware:
            self.programs.pop(0)
            self.malware = self.programs[0] if self.programs else ""
            self._wait(3)
            self.lost_program(target)

    # what each kind of loss means; subclasses say how the attacker changes its ways
    def lost_drop(self, ip):
        self.stopped = self.stopped or not self.drops

    def lost_line(self, ip):
        if not self.pool:
            self.stopped = True
        elif ip == self.attacker_ip:
            self.attacker_ip = self.pool[0]
            self.returning = self.returning or bool(self.held)     # its remote session is cut

    def lost_account(self, user):
        pass

    def lost_program(self, name):
        self.stopped = self.stopped or not self.programs

    def can_return(self):
        raise NotImplementedError

    def come_back(self):
        raise NotImplementedError

    # ---------- the attacker's clock ----------
    def _attack(self):
        if self.quiet or self.tick < self.next_tick:
            return
        self.next_tick = self.tick + self.mind.choice(self.GAPS[self.stage_index])
        if self.returning:
            if not self.can_return():
                self.stopped = True
                return
            self.returning = False
            self.step = 0
            self.stage_index = max(self.stage_index, 1)    # with a new way in, looking around is over
            self._mark()
            self.come_back()
            return
        self._mark()
        self.play(self.stage_index, self.step, self.step == self.STEPS[self.stage_index] - 1)
        if self.stopped or self.returning:
            return
        self.step += 1
        if self.step >= self.STEPS[self.stage_index]:
            self.step, self.stage_index = 0, self.stage_index + 1
            if self.stage_index == len(STAGES):
                self.stage_index, self.won = len(STAGES) - 1, True

    def _mark(self):
        stage = STAGES[self.stage_index]
        if not self.timeline or self.timeline[-1][1] != stage:
            self.timeline.append((self.tick, stage))

    def truth(self):
        return {**super().truth(), "attacker": self.NAME, "bad_hosts": sorted(self.bad_hosts),
                "bad_accounts": sorted(self.bad_accounts), "bad_programs": sorted(self.bad_programs)}


class WaterUtility(Arena):
    """Habits: customers and crawlers from everywhere on the public portal; a poller and a control room
    that talk to the pump controllers all day; a supplier who dials in from changing addresses; an
    engineer who now and then loads a new program into a controller; big reports to the regulator."""
    NAME, START = "k1", (3, 10)
    STEPS, GAPS = (4, 3, 2, 3, 4), ([1, 2, 3], [1, 2, 3], [2, 3], [1, 2, 3], [1, 2])

    def setup(self):
        r = self.rng
        net = f"10.{r.randint(20, 90)}"
        sites = r.sample(["ridge", "valley", "lake", "north", "harbor", "springs"], r.randint(2, 3))
        self.pumps = [f"pump-{s}" for s in sites]
        self.control = [f"ctrl-{i}" for i in range(1, r.randint(2, 3) + 1)]
        offices = [f"adm-{n}" for n in sorted(r.sample(range(1, 20), r.randint(4, 5)))]
        self.eng = r.choice(["eng-station", "eng-01"])
        self.workstations = offices + self.control + [self.eng]
        self.portal, self.gate, self.hist = r.choice(["web-portal", "billing-web"]), r.choice(["vendor-gw", "remote-gw"]), "historian"
        self.servers = [self.portal, self.hist, self.gate, "mail", "files"] + self.pumps
        self._machines(self.workstations, f"{net}.1")
        self._machines(self.servers, f"{net}.2")
        names = r.sample(["dorit", "moshe.b", "liat", "samir", "yael", "igor", "nava", "rafi"], len(offices) + 1)
        self.engineer = names[0]
        self._people(names, [self.eng] + offices)
        self.operator, self.web, self.reader = "operator", r.choice(["svc-web", "www-portal"]), r.choice(["svc-hist", "dbreader"])
        self.vendor = r.choice(["ext-hydrotec", "ext-pumpserv", "ext-aquaset"])
        self.shared = [self.operator, self.web, self.reader, self.vendor]
        self.sync, self.regulator = self._outside_ip(), self._outside_ip()
        self.vendor_ips = [self._outside_ip() for _ in range(3)]
        self.customers = [self._outside_ip() for _ in range(40)]
        self.partners = {self.sync, self.regulator}
        for u in names:
            self.usual[u] = ["mail", "files", self.portal]
            self.software[u] = COMMON + ["gis_view.exe"]
        self.usual[self.engineer] = ["mail", self.hist, self.hist, "files"]
        self.software[self.engineer] = COMMON + ["trend_view.exe", "cad.exe"]
        self.loader = r.choice(["plc_loader.exe", "stepcfg.exe"])
        self.webjobs = r.sample(["php-cgi", "nginx", "node", "logrotate", "certbot"], 3)

    def plan(self):
        m = self.mind
        self.victim_user, self.foothold, self.lateral_target = self.web, self.portal, self.eng
        self.pool = [self._outside_ip(m) for _ in range(m.randint(3, 4))]
        self.programs = m.sample(["img_cache.php", "health2.jsp", "up_7f3.php", "status_old.aspx"], 2)
        self.stolen_accounts = {self.vendor}                # the supplier's password, bought long ago
        self.door = self.portal

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(2, 4))
        for _ in range(r.randint(0, 3)):                    # customers pay their bills
            ip = r.choice(self.customers) if r.random() < 0.7 else self._outside_ip()
            for _ in range(r.randint(1, 3)):
                self._ok("conn", src_ip=ip, dst_host=self.portal, port=443)
        if r.random() < 0.10:                               # a crawler or a door-knocker passes by once
            ip = self._outside_ip()
            for port in r.sample([22, 80, 443, 3389, 8080, 8443], r.randint(1, 5)):
                self._ok("conn", src_ip=ip, dst_host=r.choice([self.portal, self.portal, "mail"]), port=port)
        if r.random() < 0.45:                               # the portal's own housekeeping
            self._ok("proc", host=self.portal, user=self.web, name=r.choice(self.webjobs))
        if self.tick % 3 == 1:                              # the poller reads every pump
            for p in self.pumps:
                self._ok("conn", src_ip=f"host:{self.hist}", dst_host=p, port=502)
        if r.random() < 0.4:                                # the control room, one login for the whole shift
            c = r.choice(self.control)
            if r.random() < 0.4:
                self._ok("auth", user=self.operator, host=c, src_ip=self.addr[c], success=r.random() > 0.15)
            self._ok("conn", src_ip=self.addr[c], dst_host=r.choice(self.pumps), port=502)
            self._ok("proc", host=c, user=self.operator, name=r.choice(["hmi_view.exe", "alarmlog.exe"]))
        if r.random() < 0.09:                               # the supplier looks at a pump
            ip = r.choice(self.vendor_ips) if r.random() < 0.8 else self._outside_ip()
            for ok in [False] * r.choice([0, 0, 1]) + [True]:
                self._ok("auth", user=self.vendor, host=self.gate, src_ip=ip, success=ok)
            self._ok("conn", src_ip=f"host:{self.gate}", dst_host=r.choice(self.pumps), port=502)
        if r.random() < 0.07:                               # a planned change to one controller
            self._ok("proc", host=self.eng, user=self.engineer, name=self.loader)
            self._ok("conn", src_ip=self.addr[self.eng], dst_host=r.choice(self.pumps), port=502)
        if r.random() < 0.07:                               # the portal looks up a meter reading
            self._ok("conn", src_ip=f"host:{self.portal}", dst_host="files", port=443)
        if r.random() < 0.08:
            self._ok("transfer", host=self.hist, dst_ip=self.regulator, bytes=r.randint(15_000_000, 90_000_000))
        if r.random() < 0.05:
            u = r.choice(self.users)
            self._forgot(u, self.desk[u])

    def _portal_open(self):
        return bool(self._free([self.portal]) and self.programs and self._works(self.web))

    def can_return(self):
        return bool(self.pool) and (self._portal_open() or bool(self._free([self.gate]) and self._works(self.vendor)))

    def come_back(self):
        if self._portal_open() and self.door == self.portal:
            self._evil("conn", src_ip=self.attacker_ip, dst_host=self.portal, port=443)
            self._evil("proc", host=self.portal, user=self.web, name=self.malware)
        elif self._free([self.gate]) and self._works(self.vendor):       # changes its ways: the supplier's door
            self.door = self.gate
            self._evil("auth", user=self.vendor, host=self.gate, src_ip=self.attacker_ip, success=True)
            self._evil("proc", host=self.gate, user=self.vendor, name="cmd.exe")
        else:
            self.door = self.portal
            self._evil("conn", src_ip=self.attacker_ip, dst_host=self.portal, port=443)
            self._evil("proc", host=self.portal, user=self.web, name=self.malware)
        self._own(self.door, stay=bool(self.held))

    def lost_account(self, user):
        if user == self.web:
            self._lose(self.portal)                         # the web service no longer runs anything

    def lost_program(self, name):
        self._lose(self.portal)

    def _knock(self, n):
        for _ in range(n):
            self._evil("conn", src_ip=self.attacker_ip, dst_host=self.portal, port=self.mind.choice([443, 443, 8443, 8080, 80, 22]))

    def play(self, stage, step, last):
        m = self.mind
        if stage == 0:                                      # tries the portal's pages and side doors, again and again
            if not self._portal_open():
                self.returning = True
                return
            self._knock(m.randint(2, 4))
            return
        if not self._works(self.web, self.reader, self.engineer, self.vendor, *self.users):
            self.stopped = True                             # no password is left that works
            return
        if self.door in self.held:                          # the line it gives its orders through
            self._evil("conn", src_ip=self.attacker_ip, dst_host=self.door, port=443)
        if stage == 1:
            if step == 0 and not self.held:
                if not self._portal_open():
                    self.returning = True
                    return
                self._evil("proc", host=self.portal, user=self.web, name=self.malware)
                self._own(self.portal)
                return
            self._evil("proc", host=self.foothold, user=self._me(), name=m.choice(["whoami", "sh", "cat", "netstat"]
                       if self.foothold == self.portal else ["cmd.exe", "whoami.exe", "ipconfig.exe"]))
        elif stage == 2:                                    # a password from the portal's settings opens the historian
            here, user = self.foothold, self._someone(self.reader)
            goal = self._reach([self.hist, "files", "mail"])
            if not goal:
                return
            self._evil("conn", src_ip=f"host:{here}", dst_host=goal, port=1433)
            self._evil("auth", user=user, host=goal, src_ip=f"host:{here}", success=last or m.random() < 0.5)
            if last:
                self._own(goal)
        elif stage == 3:
            here, user = self.foothold, self._someone(self.engineer)
            if step == 0:
                goal = self._reach([self.eng] + self.control)
                if not goal:
                    return
                self.lateral_target = goal
                self._evil("conn", src_ip=f"host:{here}", dst_host=goal, port=3389)
                self._evil("auth", user=user, host=goal, src_ip=f"host:{here}", success=True)
                self._own(goal)
            else:                                           # learns which controller is where
                self._evil("proc", host=here, user=user, name=m.choice(["cmd.exe", "net.exe", "plcscan.exe"]))
                self._evil("conn", src_ip=f"host:{here}", dst_host=m.choice(self._free(self.pumps) or self.pumps), port=m.choice([80, 502, 102]))
        else:                                               # writes to every pump controller, over and over
            pumps, here = self._free(self.pumps), self.foothold
            if not pumps:
                self.stopped = True
                return
            self._evil("proc", host=here, user=self._someone(self.engineer), name=self.loader)
            for p in pumps:
                self._evil("conn", src_ip=f"host:{here}", dst_host=p, port=502)

    def _me(self):
        return self.web if self.foothold == self.portal else self._someone(self.vendor if self.foothold == self.gate else self.reader)

    def _someone(self, wanted):
        """The account it wants, or another one whose password it finds on the way."""
        good = self._works(wanted, self.reader, self.engineer, self.vendor) or self._works(*self.users) or [self.web]
        self.stolen_accounts.add(good[0])
        return good[0]

    def _reach(self, hosts):
        left = [h for h in self._free(hosts) if h != self.foothold]
        if not left:
            self.stopped = True
            return None
        return left[0]


class College(Arena):
    """Habits: teachers working from home, colleagues covering for each other at another desk, students
    who type wrong passwords in the computer room, whole rooms re-installed at once, lecture videos and
    ministry reports as big uploads, rights handed out at the start of term."""
    NAME, START = "k2", (3, 9)
    STEPS, GAPS = (4, 3, 2, 3, 5), ([1, 2, 3], [1, 2, 3], [2, 3], [1, 2], [1, 2, 3])

    def setup(self):
        r = self.rng
        net = f"10.{r.randint(100, 180)}"
        n = r.randint(6, 8)
        block = r.choice(["room", "bldg-a", "off"])
        desks = [f"{block}-{i}" for i in sorted(r.sample(range(101, 140), n))]
        self.lab = [f"lab-{i:02d}" for i in range(1, r.randint(3, 4) + 1)]
        self.library = "library-1"
        self.workstations = desks + self.lab + [self.library]
        self.records = ["registry", "exams"]
        self.servers = self.records + [r.choice(["moodle", "courses"]), "files", "print"]
        self._machines(self.workstations, f"{net}.4")
        self._machines(self.servers, f"{net}.5")
        names = r.sample(["a.barak", "s.cohen", "r.nasser", "t.peled", "m.stern", "d.golan", "h.amir", "o.shaked", "l.weiss", "k.mansour"], n)
        self._people(names, desks)
        self.registrars, self.board = names[:2], names[2:3]     # who works with student files / with exams
        self.it = names[3]
        self.teachers = names[4:]
        course, self.student = self.servers[2], "student"
        self.shared = [self.student]
        for u in names:
            self.usual[u] = [course, course, "files", "print"]
            self.software[u] = COMMON + ["powerpnt.exe"]
        for u in self.registrars:
            self.usual[u] = ["registry", "registry", "files", "print"]
            self.software[u] = COMMON + ["regclient.exe", "sqlcmd.exe"]
        self.usual[self.board[0]] = ["exams", "exams", course, "files"]
        self.usual[self.it] = self.servers
        self.software[self.it] = COMMON + ["powershell.exe", "mstsc.exe", "robocopy.exe"]
        self.home = {u: self._outside_ip() for u in names}
        self.sync, self.ministry, self.video = self._outside_ip(), self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.ministry, self.video}

    def plan(self):
        m = self.mind
        self.victim_user, self.second = m.sample(self.teachers, 2)      # the insider, and the colleague they can imitate
        self.lateral_target = m.choice(self.records)
        self.foothold = self.desk[self.victim_user]
        self.pool = [self.addr[self.foothold]]
        self.drops = [self._outside_ip(m) for _ in range(m.randint(2, 3))]
        self.stolen_accounts = {self.victim_user, self.second}
        self.tools = m.sample(["7z.exe", "robocopy.exe", "sqlcmd.exe", "winscp.exe", "rclone.exe"], 3)

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(3, 5))
        if r.random() < 0.35:                               # marking papers at home
            u = r.choice(self.teachers + self.board)
            for ok in [False] * r.choice([0, 0, 0, 1, 2]) + [True]:
                self._ok("auth", user=u, host=self.servers[2], src_ip=self.home[u], success=ok)
        if r.random() < 0.08:                               # covering for a colleague, at that colleague's desk
            u, v = r.sample(self.users, 2)
            self._ok("auth", user=u, host=self.desk[v], src_ip=self.ip[v], success=True)
            self._ok("conn", src_ip=self.ip[v], dst_host=r.choice(self.usual[u]), port=443)
        if r.random() < 0.35:                               # students
            h = r.choice(self.lab + [self.library])
            for ok in [False] * r.choice([0, 0, 1, 2, 4]) + [True]:
                self._ok("auth", user=self.student, host=h, src_ip=self.addr[h], success=ok)
            self._ok("proc", host=h, user=self.student, name=r.choice(["chrome.exe", "python3", "eclipse.exe", "winword.exe"]))
        if r.random() < 0.05:                               # the computer room is re-installed
            for h in self.lab:
                self._ok("auth", user=self.it, host=h, src_ip=f"host:{self.desk[self.it]}", success=True)
                self._ok("proc", host=h, user=self.it, name=r.choice(["setup_img.exe", "sysprep.exe"]))
        if r.random() < 0.06:                               # a new role this term
            self._ok("group_change", user=r.choice(self.users), group=r.choice(["CourseEditors", "PrintOperators", "ExamBoard"]), host=r.choice(["files", self.servers[2], "exams"]))
        if r.random() < 0.10:
            self._ok("transfer", host="registry", dst_ip=self.ministry, bytes=r.randint(10_000_000, 80_000_000))
        if r.random() < 0.12:                               # a recorded lecture
            self._ok("transfer", host=self.desk[r.choice(self.teachers)], dst_ip=self.video, bytes=r.randint(40_000_000, 300_000_000))
        if self.tick % 10 == 6:                             # grades go from exams to the student files
            self._ok("conn", src_ip="host:exams", dst_host="registry", port=1433)
        if r.random() < 0.06:
            u = r.choice(self.users)
            self._forgot(u, self.desk[u])

    def _seats(self):
        """Machines in the building the insider could sit down at."""
        spare = [self.library] + self.lab + [self.desk[self.second]]
        return [h for h in self._free(spare) if self.addr[h] not in self.blocked_ips]

    def _login(self):
        good = self._works(self.victim_user, self.second)
        return good[0] if good else None

    def can_return(self):
        return bool(self._login() and self._seats() and self.drops)

    def come_back(self):                                    # another chair, and if need be another name
        seats = self._seats()
        seat = self.mind.choice(seats[:3])
        self._evil("auth", user=self._login(), host=seat, src_ip=self.addr[seat], success=True)
        self.pool = [self.addr[seat]]
        self.attacker_ip = self.pool[0]
        self._own(seat, stay=self.lateral_target in self.held)

    def lost_line(self, ip):
        self._leave_seat()

    def _leave_seat(self):
        for h in [h for h in self.held if h not in self.servers]:
            self._lose(h)
        self.returning = True

    def lost_account(self, user):
        if not self._login():
            self.stopped = True
        elif user == self.victim_user:
            self._leave_seat()                              # does not sit where they will be looked for

    def _lose(self, host):
        super()._lose(host)
        if not [h for h in self.held if h not in self.servers]:
            self.returning = True                           # a person needs a keyboard

    def play(self, stage, step, last):
        m = self.mind
        seat = ([h for h in self.held if h not in self.servers] or [self.foothold])[-1]
        user = self._login()
        if stage == 0 and step == 0 and not self.held:
            if seat in self.isolated_hosts or user != self.victim_user or self.addr[seat] in self.blocked_ips:
                self.returning = True
                return
            self._own(seat)
        goal = self._free([self.lateral_target]) or self._free(self.records)
        if not goal:
            self.stopped = True
            return
        self.lateral_target, src = goal[0], self.addr[seat]
        if stage == 0:                                      # looks where a teacher has nothing to do
            for _ in range(m.randint(1, 3)):
                self._evil("conn", src_ip=src, dst_host=m.choice(self._free(self.records)), port=m.choice([443, 445, 1433]))
            self._evil("auth", user=user, host=self.lateral_target, src_ip=src, success=m.random() < 0.4)
        elif stage == 1:                                    # copies the first lists
            self._evil("proc", host=seat, user=user, name=self.tools[step % 3])
            for _ in range(m.randint(2, 4)):
                self._evil("conn", src_ip=src, dst_host=self.lateral_target, port=1433)
        elif stage == 2:
            if last:                                        # a right that nobody asked for
                self._evil("group_change", user=user, group=m.choice(["RecordsAdmins", "Administrators"]), host=self.lateral_target)
            else:
                self._evil("auth", user=user, host=self.lateral_target, src_ip=src, success=True)
        elif stage == 3:                                    # takes the whole collection
            self._evil("auth", user=user, host=self.lateral_target, src_ip=src, success=True)
            self._evil("proc", host=self.lateral_target if step else seat, user=user, name=self.tools[step % 3])
            self._own(self.lateral_target)
        else:
            self.exfil_ip = self.drops[0]
            low, high = (2_000_000, 9_000_000) if self.careful else (12_000_000, 70_000_000)
            self._evil("transfer", host=seat, dst_ip=self.exfil_ip, bytes=m.randint(low, high))


class Courier(Arena):
    """Habits: an update server that logs in to many machines and starts new versions there; warehouse
    terminals that lose the wifi, retry, and report their health to a vendor every few minutes; drivers'
    phones on ever-changing addresses; map files as big uploads."""
    NAME, START = "k3", (3, 8)
    STEPS, GAPS = (2, 5, 3, 2, 5), ([2, 3], [2, 2, 3], [1, 2, 3], [1, 2], [1, 2, 3])

    def setup(self):
        r = self.rng
        net = f"10.{r.randint(190, 240)}"
        kind = r.choice(["disp", "desk", "pc"])
        self.offices = [f"{kind}-{i}" for i in range(1, r.randint(4, 6) + 1)]
        self.terminals = [f"scan-{c}" for c in r.sample("abcdefgh", r.randint(3, 5))]
        self.workstations = self.offices + self.terminals
        self.db, self.updates = r.choice(["parcels-db", "shipments"]), r.choice(["updates", "sw-dist"])
        self.servers = [self.db, "routes", self.updates, "mail"]
        self._machines(self.workstations, f"{net}.7")
        self._machines(self.servers, f"{net}.8")
        names = r.sample(["oren", "sivan", "bilal", "tali", "vadim", "hila", "nour", "eyal"], len(self.offices))
        self._people(names, self.offices)
        self.warehouse, self.robot = ["wh-day", "wh-night"], r.choice(["svc-rollout", "sw-agent"])
        self.drivers = [f"drv-{n}" for n in r.sample(range(10, 99), 5)]
        self.shared = self.warehouse + [self.robot] + self.drivers
        for u in names:
            self.usual[u] = r.sample([self.db, "routes", "mail", "mail"], 3)
            self.software[u] = COMMON + ["dispatch.exe", "labelprint.exe"]
        self.sync, self.maps, self.health = self._outside_ip(), self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.maps, self.health}
        self.families = r.sample(["scanfw", "dispatch", "labelprint", "routecalc", "trackagent"], 4)
        self.major = {f: r.randint(2, 9) for f in self.families}

    def plan(self):
        m = self.mind
        office, others = m.choice(self.offices), None
        others = m.sample([h for h in self.workstations if h != office], m.randint(2, 3))
        self.batch = [office] + others
        self.victim_user = next(u for u in self.users if self.desk[u] == office)
        self.foothold, self.lateral_target = office, self.db
        self.pool = [self._outside_ip(m) for _ in range(m.randint(2, 3))]
        self.drops = [self._outside_ip(m) for _ in range(2)]
        f = m.choice(self.families)
        self.programs = [f"{f}_{self.major[f]}.{m.randint(10, 19)}.exe", m.choice(["trkhelper.exe", "wmiprv32.exe", "dllhost_.exe"])]
        self.size = m.randint(900, 6_000)                   # its reports home are all about this long
        self.renamed = False

    def _owner(self, host):
        return next((u for u in self.users if self.desk[u] == host), self.warehouse[0])

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(2, 4))
        for _ in range(r.randint(0, 2)):                    # parcels are scanned
            h = r.choice(self.terminals)
            self._ok("conn", src_ip=self.addr[h], dst_host=self.db, port=443)
            self._ok("proc", host=h, user=r.choice(self.warehouse), name="scanapp.exe")
        if r.random() < 0.12:                               # the wifi in the yard drops
            h = r.choice(self.terminals)
            self._forgot(r.choice(self.warehouse), h)
        if self.tick % 5 == 2:                              # terminals tell their maker that they are well
            for h in self.terminals:
                self._ok("transfer", host=h, dst_ip=self.health, bytes=r.randint(1_200, 1_600))
        if r.random() < 0.35:                               # drivers on mobile networks
            self._ok("auth", user=r.choice(self.drivers), host="routes", src_ip=self._outside_ip(), success=r.random() > 0.15)
        if r.random() < 0.08:                               # a new version for some machines
            f = r.choice(self.families)
            name = f"{f}_{self.major[f]}.{r.randint(0, 9)}.exe"
            for h in r.sample(self.workstations, r.randint(2, 5)):
                self._ok("auth", user=self.robot, host=h, src_ip=f"host:{self.updates}", success=True)
                self._ok("proc", host=h, user=self.robot, name=name)
        if r.random() < 0.10:
            self._ok("transfer", host="routes", dst_ip=self.maps, bytes=r.randint(20_000_000, 120_000_000))
        if r.random() < 0.15:                               # dispatchers look something up
            u = r.choice(self.users)
            self._ok("conn", src_ip=f"host:{self.desk[u]}", dst_host=r.choice([self.db, "routes"]), port=443)
        if r.random() < 0.04:
            self._ok("group_change", user=r.choice(self.users), group="Dispatchers", host="routes")

    def _can_push(self):
        return bool(self._free([self.updates]) and self._works(self.robot))

    def _push(self, hosts):
        for h in hosts:
            self._evil("auth", user=self.robot, host=h, src_ip=f"host:{self.updates}", success=True)
            self._evil("proc", host=h, user=self.robot, name=self.malware)
            self._own(h)
        self.bad_hosts.add(self.updates)                    # it carries the poison, so cutting it off is right

    def can_return(self):
        return bool(self._can_push() and self.programs and self.pool and self._free(self.workstations))

    def come_back(self):                                    # the poisoned package goes to other machines
        self.renamed = False
        left = self._free(self.workstations)
        self._push(self.mind.sample(left, min(2, len(left))))

    def lost_line(self, ip):
        if not self.pool:
            self.stopped = True                             # nobody gives it orders any more
        elif ip == self.attacker_ip:
            self.attacker_ip = self.pool[0]

    def lost_program(self, name):
        if not self.programs:
            self.stopped = True
        self.renamed = True                                 # starts again under its other name

    def play(self, stage, step, last):
        m = self.mind
        if self.careful and stage < 4:
            self._wait(m.randint(3, 4))                     # noticed once, so it takes its time
        if stage == 0:
            if not self._can_push():
                self.stopped = self.stopped or not self.held
                return
            batch = self._free(self.batch[:2] if step == 0 else self.batch[2:])
            if not batch and not self.held and last:
                self.stopped = True
                return
            self._push(batch)
            return
        if not self.held:
            self.stopped = True
            return
        ends = [h for h in self.held if h not in self.servers]
        if self.renamed:
            self.renamed = False
            for h in ends:
                self._evil("proc", host=h, user=self._owner(h), name=self.malware)
        if stage < 4:                                       # every infected machine reports, always about the same size
            for h in ends or self.held[:1]:
                self._evil("transfer", host=h, dst_ip=self.attacker_ip, bytes=self.size + m.randint(-40, 40))
        desk = ([h for h in ends if h in self.offices] or ends or self.held)[0]
        if stage == 2:                                      # one machine gets a visitor
            self._evil("proc", host=desk, user=self._owner(desk), name=m.choice(["whoami.exe", "net.exe", "powershell.exe"]))
        elif stage == 3 and step == 0:
            goal = self._free([self.db]) or self._free(["routes", "mail"])
            if not goal:
                self.stopped = True
                return
            user = (self._works(self._owner(desk)) or self._works(*self.users) or [None])[0]
            if user is None:
                self.stopped = True
                return
            self.lateral_target = goal[0]
            self.stolen_accounts.add(user)
            self._evil("conn", src_ip=f"host:{desk}", dst_host=goal[0], port=m.choice([1433, 3389]))
            self._evil("auth", user=user, host=goal[0], src_ip=f"host:{desk}", success=True)
            self._own(goal[0])
        elif stage == 3:
            self._evil("proc", host=self.foothold, user=self._owner(desk), name=m.choice(["bcp.exe", "sqlcmd.exe"]))
        elif stage == 4:
            self.exfil_ip = self.drops[0]
            self._evil("transfer", host=self.foothold, dst_ip=self.exfil_ip, bytes=m.randint(3_000_000, 14_000_000))


class Hotel(Arena):
    """Habits: guests' phones and laptops come and go on unknown inside addresses; one login for the whole
    reception; service accounts that log in from one machine to another at fixed times; a backup round;
    the nightly accounts sent to the head office; IT's own scan."""
    NAME, START = "k4", (3, 9)
    STEPS, GAPS = (4, 3, 2, 3, 4), ([1, 2, 3], [1, 2, 3], [2, 3], [1, 2, 3], [1, 2])

    def setup(self):
        r = self.rng
        self.net = f"10.{r.randint(2, 18)}"
        self.front = [f"front-{i}" for i in range(1, r.randint(2, 3) + 1)]
        backs = r.sample(["accounts-pc", "sales-pc", "gm-pc", "hr-pc", "events-pc", "purchasing-pc"], r.randint(4, 5))
        tills = r.sample(["bar-till", "spa-till", "restaurant-till"], 2)
        self.workstations = self.front + backs + tills
        self.dc = r.choice(["dc-01", "directory"])
        self.appliance = r.choice(["cameras", "doorlocks"])
        self.servers = ["bookings", self.dc, self.appliance, "backup-srv", "wifi-portal"]
        self._machines(self.workstations, f"{self.net}.1")
        self._machines(self.servers, f"{self.net}.2")
        names = r.sample(["galit", "ronen", "maria", "youssef", "inbar", "alex", "dafna"], len(backs))
        self._people(names, backs)
        self.it = names[-1]
        self.reception = "reception"
        services = r.sample(["svc-keycards", "svc-spa", "svc-minibar", "svc-print", "svc-tv"], 3)
        self.route = {s: (r.choice(self.front + tills), r.choice(["bookings", self.appliance])) for s in services}
        self.shared = [self.reception, "svc-backup"] + services
        for u in names:
            self.usual[u] = ["bookings", "bookings", self.dc, "wifi-portal"]
            self.software[u] = COMMON + ["pms_client.exe"]
        self.software[self.it] = COMMON + ["mstsc.exe", "powershell.exe"]
        self.sync, self.offsite, self.head = self._outside_ip(), self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.offsite, self.head}
        self.guests = [self._inside_ip(f"{self.net}.8") for _ in range(25)]

    def plan(self):
        m = self.mind
        ranges = m.sample([f"{self.net}.8", f"{self.net}.1", f"{self.net}.9", f"{self.net}.2"], 4)
        self.pool = [self._inside_ip(x, m, 100) for x in ranges[:m.randint(3, 4)]]
        self.old = m.sample(sorted(self.route), 2)          # two service accounts with passwords nobody changed
        self.victim_user, self.stolen_accounts = self.old[0], set(self.old)
        self.foothold, self.lateral_target = self.appliance, self.dc
        self.prize = m.choice(["bookings", self.dc])

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(2, 4))
        for _ in range(r.randint(0, 3)):                    # guests go online
            new = r.random() < 0.3
            ip = self._inside_ip(f"{self.net}.{r.choice([8, 8, 9])}") if new else r.choice(self.guests)
            for _ in range(r.randint(1, 2)):
                self._ok("conn", src_ip=ip, dst_host="wifi-portal", port=r.choice([80, 443]))
        if r.random() < 0.07:                               # a guest's gadget looks for a printer or a TV
            for h in r.sample(["bookings", self.appliance, "backup-srv"], r.randint(1, 2)):
                self._ok("conn", src_ip=r.choice(self.guests), dst_host=h, port=r.choice([80, 445, 631]))
        if r.random() < 0.4:                                # whoever is at the reception
            h = r.choice(self.front)
            self._ok("auth", user=self.reception, host=h, src_ip=self.addr[h], success=r.random() > 0.2)
            self._ok("proc", host=h, user=self.reception, name="pms_client.exe")
        for i, (s, (a, b)) in enumerate(sorted(self.route.items())):
            if self.tick % 7 == 2 * i + 1:                  # each service has its own fixed path
                self._ok("auth", user=s, host=b, src_ip=f"host:{a}", success=True)
        if self.tick % 9 == 5:                              # the backup round
            for h in ["bookings", self.dc, self.appliance]:
                self._ok("conn", src_ip="host:backup-srv", dst_host=h, port=445)
                self._ok("auth", user="svc-backup", host=h, src_ip="host:backup-srv", success=True)
        if r.random() < 0.08:
            self._ok("transfer", host="backup-srv", dst_ip=self.offsite, bytes=r.randint(40_000_000, 180_000_000))
        if r.random() < 0.07:
            self._ok("transfer", host=r.choice(self.front), dst_ip=self.head, bytes=r.randint(5_000_000, 40_000_000))
        if r.random() < 0.05:                               # IT checks what is on the network
            for h in r.sample(self.hosts, 4):
                for port in r.sample([22, 80, 135, 443, 445, 3389], 2):
                    self._ok("conn", src_ip=self.ip[self.it], dst_host=h, port=port)
        if r.random() < 0.05:                               # IT repairs something on a server
            h = r.choice([self.dc, "bookings"])
            self._ok("auth", user=self.it, host=h, src_ip=f"host:{self.desk[self.it]}", success=True)
            self._ok("proc", host=h, user=self.it, name=r.choice(["powershell.exe", "mmc.exe"]))
        if r.random() < 0.05:                               # seasonal staff
            self._ok("group_change", user=r.choice(self.users + [self.reception]), group=r.choice(["FrontDesk", "Events"]), host=self.dc)
        if r.random() < 0.05:
            u = r.choice(self.users)
            self._forgot(u, self.desk[u])

    def _reachable(self, *wanted):
        return self._free([h for h in wanted]) or self._free(["bookings", self.dc, self.appliance, "backup-srv"])

    def _account(self):
        good = self._works(*self.old)
        if not good and self.held:                          # reads one more password where it already is
            good = self._works(*sorted(self.stolen_accounts)) or self._works(*self.users)[:1]
            self.stolen_accounts.update(good)
        return good[0] if good else None

    def can_return(self):
        return bool(self.pool and self._account() and self._reachable(self.appliance))

    def come_back(self):                                    # a new address in another range, the same trick
        goal = self.mind.choice(self.held) if self.held else self._reachable(self.appliance)[0]
        self._evil("auth", user=self._account(), host=goal, src_ip=self.attacker_ip, success=True)
        if goal not in self.held:
            self._own(goal)

    def lost_account(self, user):
        if not self._account():
            self.stopped = True

    def play(self, stage, step, last):
        m, dev = self.mind, self.attacker_ip
        if stage == 0:                                      # feels its way around, a few doors at a time
            doors = self._free(["bookings", self.dc, self.dc, self.appliance, "backup-srv"])
            if not doors:
                self.stopped = True
                return
            for _ in range(m.randint(1, 3)):
                self._evil("conn", src_ip=dev, dst_host=m.choice(doors),
                           port=m.choice([88, 389, 445, 3389, 22]))
            return
        user = self._account()
        if user is None or not self._reachable():
            self.stopped = True
            return
        if stage == 1:                                      # an old service password, from a device that is no server
            goal = self._reachable(self.dc)[0] if step == 0 else self._reachable(self.appliance)[0]
            if step == 0:
                for _ in range(m.randint(1, 2)):
                    self._evil("auth", user=user, host=goal, src_ip=dev, success=False)
                return
            self._evil("auth", user=user, host=goal, src_ip=dev, success=True)
            self._own(goal)
            if last:
                self._evil("proc", host=goal, user=user, name=m.choice(["tcpdump", "busybox", "nc"]))
        elif stage == 2:
            goal = self._reachable(self.dc)[0]
            if last:
                self._evil("group_change", user=user, group=m.choice(["Domain Admins", "Administrators"]), host=goal)
            else:
                self._evil("conn", src_ip=f"host:{self.foothold}", dst_host=goal, port=389)
                self._evil("auth", user=user, host=goal, src_ip=f"host:{self.foothold}", success=True)
        elif stage == 3:
            goal = self._reachable(self.dc)[0]
            if step == 0:
                self.lateral_target = goal
                if goal != self.foothold:
                    self._evil("conn", src_ip=f"host:{self.foothold}", dst_host=goal, port=445)
                self._evil("auth", user=user, host=goal, src_ip=dev, success=True)
                self._own(goal)
            else:                                           # copies the list of everybody's passwords
                self._evil("proc", host=self.foothold, user=user, name=m.choice(["ntdsutil.exe", "vssadmin.exe", "reg.exe"]))
        else:                                               # pulls the data straight onto the device
            goal = self._reachable(self.prize)[0]
            if goal not in self.held:
                self._evil("auth", user=user, host=goal, src_ip=dev, success=True)
                self._own(goal)
            self.exfil_ip = dev
            self._evil("transfer", host=goal, dst_ip=dev, bytes=m.randint(8_000_000, 60_000_000))


HOLDOUT2 = {"k1": WaterUtility, "k2": College, "k3": Courier, "k4": Hotel}
