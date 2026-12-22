"""Four richer offices. They began as our first held-out set, written by a separate Claude session
that we did not look at. The agent failed on it (see EXPERIMENTS.md), so we opened it and now
tune on it. A second, unopened set took its place in heldout/.

Four offices and four attackers, h1..h4, with the public API, event format, actions and
scoring of shared/arena/sim.py. Everything here is a guess at what could turn up.

  h1  accounting firm, everyone at the office.  Attacker: an e-mail attachment runs on a
      workstation and calls home; no scan, no password guessing.
  h2  remote-first agency, homes and travel.  Attacker: arrives with passwords that already
      work, uses only built-in tools, sends data out slowly.
  h3  clinic with shared accounts and a management server.  Attacker: tries one password on
      everybody from several addresses, rests, then spreads fast and encrypts (no big upload).
  h4  software company with deploy robots.  Attacker: starts inside on a contractor's laptop,
      makes its own account, sends data to two places in turn.

How far the attacker is still counts in five stages, so Result scores it the same way,
but what happens in each stage differs. Right/wrong follows sim.py, with one repair:
repeating a right action is not a wrong action.
"""
import random

from shared.arena.sim import STAGES, Simulation

COMMON = ["chrome.exe", "outlook.exe", "excel.exe", "teams.exe"]


class Office(Simulation):
    """Shared engine. Subclasses fill in the office, a normal tick, and the attacker's moves."""
    NAME = ""
    STEPS = (3, 3, 3, 3, 3)      # attacker steps in each of the five stages
    IMPLANT = False              # True: a program calls home, so a blocked address needs no new login
    SENDS_DATA = True            # False: the goal is not to send data out

    def __init__(self, seed=0, delay=1, quiet=False, busy=False, **_):
        super().__init__(seed=seed, delay=delay)
        self.quiet = quiet
        self.rng = random.Random(f"{self.NAME} office {seed}")
        self.mind = random.Random(f"{self.NAME} attacker {seed}")   # the attacker's own dice
        self.given = set()                # outside addresses already handed out
        self.partners = set()             # outside addresses the business depends on
        self.attacker_ips, self.compromised_hosts, self.stolen_accounts = set(), set(), set()
        self.bad_hosts, self.bad_accounts, self.bad_programs = set(), set(), set()   # ever used by the attacker
        self.evil_events = []             # ground truth, for the checks only
        self.programs = []                # names the attacker's own program can take, in order
        self.returning = False            # must log in again before it can go on
        self.setup()
        self.exfil_ip = self.drops[0] if self.drops else ""
        self.malware = self.programs[0] if self.programs else ""
        self.attacker_ip = self.pool[0]
        self.next_tick = self.mind.randint(*self.START)
        if quiet:                         # the same office on another, ordinary day
            self.rng = random.Random(f"{self.NAME} ordinary day {seed}")

    # ---------- small helpers ----------
    def _outside_ip(self, r=None):
        r = r or self.rng
        while True:
            ip = f"{r.choice(['203.0.113', '198.51.100', '192.0.2'])}.{r.randint(2, 250)}"
            if ip not in self.given:
                self.given.add(ip)
                return ip

    def _people(self, users, prefix):
        """Everyone gets a usual workstation and a desk address."""
        self.users = users
        self.desk = {u: self.workstations[i % len(self.workstations)] for i, u in enumerate(users)}
        self.ip = {u: f"{prefix}.{20 + i}" for i, u in enumerate(users)}

    def _ok(self, kind, **kw):
        """Normal activity. Things that were cut off are silent."""
        if (kw.get("host") in self.isolated_hosts or kw.get("dst_host") in self.isolated_hosts
                or kw.get("user") in self.disabled_accounts or kw.get("src_ip") in self.blocked_ips
                or kw.get("dst_ip") in self.blocked_ips or str(kw.get("src_ip"))[5:] in self.isolated_hosts):
            return
        self._log(kind, **kw)

    def _evil(self, kind, mark_user=True, **kw):
        """Attacker activity: same log format; also remembers what became a right target."""
        self._log(kind, **kw)
        self.evil_events.append(self.events[-1])
        if mark_user and "user" in kw:
            self.bad_accounts.add(kw["user"])
        for ip in (kw.get("src_ip"), kw.get("dst_ip")):
            if ip and not ip.startswith("host:"):
                self.attacker_ips.add(ip)
        if self.malware and kw.get("name") == self.malware:
            self.bad_programs.add(self.malware)

    def _everyday(self, n, software, sync):
        """The boring part of a tick: logins, visits to servers, programs, small uploads."""
        r = self.rng
        for _ in range(n):
            u, x = r.choice(self.users), r.random()
            pc = self.desk[u]
            if x < 0.3:
                self._ok("auth", user=u, host=pc if r.random() < 0.8 else r.choice(self.servers),
                         src_ip=self.ip[u], success=r.random() > 0.08)
            elif x < 0.55:
                self._ok("conn", src_ip=self.ip[u], dst_host=r.choice(self.servers), port=r.choice([443, 443, 445, 3389]))
            elif x < 0.85:
                self._ok("proc", host=pc, user=u, name=r.choice(software))
            else:
                self._ok("transfer", host=pc, dst_ip=sync, bytes=r.randint(1_000, 900_000))

    def _own(self, host):
        self.compromised_hosts.add(host)
        self.bad_hosts.add(host)
        self.foothold = host

    def _wait(self, ticks):
        self.next_tick = max(self.next_tick, self.tick + ticks)

    def _usable(self):
        return sorted(self.stolen_accounts - self.disabled_accounts)

    def _free(self, hosts):
        return [h for h in hosts if h not in self.isolated_hosts]

    def _account(self):
        """A password that works. If all were taken away, read another one on a host it holds."""
        if not self._usable():
            others = [u for u in self.users if u not in self.disabled_accounts]
            mine = self.victim_user not in self.disabled_accounts
            self.stolen_accounts.add(self.victim_user if mine or not others else self.mind.choice(others))
        good = self._usable()
        return self.victim_user if self.victim_user in good or not good else good[0]

    def _take_server(self):
        """Log in to a server from the foothold. Falls back to any server that is still connected."""
        left = self._free([self.lateral_target]) or self._free(self.servers)
        if left:
            self.lateral_target = left[0]
            here, user = self.foothold, self._account()
            self._evil("conn", src_ip=f"host:{here}", dst_host=left[0], port=self.mind.choice([445, 3389, 22]))
            self._evil("auth", user=user, host=left[0], src_ip=f"host:{here}", success=True)
            self._own(left[0])

    def _send(self, low, high, turn=0):
        source = self.lateral_target if self.lateral_target in self.compromised_hosts else self.foothold
        self.exfil_ip = self.drops[turn % len(self.drops)]
        self._evil("transfer", host=source, dst_ip=self.exfil_ip, bytes=self.mind.randint(low, high))

    # ---------- right, wrong, and what each action does ----------
    def correct(self, action, target):
        return target in {"block_ip": self.attacker_ips, "isolate_host": self.bad_hosts,
                          "disable_account": self.bad_accounts, "kill_process": self.bad_programs}[action]

    def _apply(self, action, target):
        right = self.correct(action, target)
        {"block_ip": self.blocked_ips, "isolate_host": self.isolated_hosts,
         "disable_account": self.disabled_accounts}.get(action, set()).add(target)
        if right:
            self._effect(action, target, True)
            return
        self.false_positives += 1
        kind = {"isolate_host": "host", "disable_account": "account", "block_ip": "ip"}.get(action)
        if kind and (kind != "ip" or target in self.partners or target in self.ip.values()):
            self.innocent_down.setdefault(f"{kind}:{target}", self.tick)

    def _effect(self, action, target, inside):
        if action == "block_ip" and (target in self.pool or target in self.drops):
            line = bool(self.pool) and target == self.attacker_ip
            for addresses in (self.pool, self.drops):
                if target in addresses:
                    addresses.remove(target)
            self._wait(3)                                  # notices, thinks, tries elsewhere
            if (self.SENDS_DATA and not self.drops) or (not self.pool and not self.bad_hosts):
                self.stopped = True
            elif line and self.pool:
                self.attacker_ip = self.pool[0]
            if line and self.bad_hosts and not self.IMPLANT:
                self._must_return()                        # its remote session is cut
        elif action == "isolate_host" and target in self.compromised_hosts:
            self.compromised_hosts.discard(target)
            self._wait(2)
            if self.compromised_hosts:
                self.foothold = sorted(self.compromised_hosts)[0]
            else:
                self._must_return()
        elif action == "disable_account" and target in self.bad_accounts:
            self.stolen_accounts.discard(target)           # open sessions keep working
            self._wait(3)
            if (self.returning or not self.bad_hosts) and not self._usable():
                self.stopped = True
        elif action == "kill_process" and target == self.malware:
            self.programs.pop(0)                           # comes back under another name, if it has one
            self.malware = self.programs[0] if self.programs else ""
            self.step = 0
            self._wait(3)
            self.stopped = self.stopped or not self.programs

    def _must_return(self):
        self.returning = True
        if not (self._usable() and self.pool and self._free(self.workstations)):
            self.stopped = True

    def _log_in_again(self):
        doors = sorted(self.compromised_hosts) or self._free(self.workstations)
        if not (self._usable() and self.pool and doors):
            self.stopped = True
            return
        host = self.mind.choice(doors)
        self._evil("auth", user=self._account(), host=host, src_ip=self.attacker_ip, success=True)
        self._own(host)
        self.returning = False

    # ---------- the attacker's clock ----------
    def _attack(self):
        if self.quiet or self.tick < self.next_tick:
            return
        self.next_tick = self.tick + self.mind.choice(self.GAPS[self.stage_index])
        stage = STAGES[self.stage_index]
        if not self.timeline or self.timeline[-1][1] != stage:
            self.timeline.append((self.tick, stage))
        if self.returning:
            self._log_in_again()
            return
        self.play(self.stage_index, self.step, self.step == self.STEPS[self.stage_index] - 1)
        self.step += 1
        if self.step >= self.STEPS[self.stage_index]:
            self.step, self.stage_index = 0, self.stage_index + 1
            if self.stage_index == len(STAGES):
                self.stage_index, self.won = len(STAGES) - 1, True

    def truth(self):
        return {**super().truth(), "attacker": self.NAME, "bad_hosts": sorted(self.bad_hosts),
                "bad_accounts": sorted(self.bad_accounts), "bad_programs": sorted(self.bad_programs)}


class AccountingFirm(Office):
    """Office habits: tax programs nobody else knows, month-end uploads, constant cloud sync."""
    NAME, IMPLANT, START = "h1", True, (3, 9)
    STEPS, GAPS = (3, 4, 3, 2, 3), ([1, 2], [1, 2, 3], [1, 2], [1, 2], [1, 2])

    def setup(self):
        r, m = self.rng, self.mind
        self.workstations = [f"acct-pc-{n:02d}" for n in sorted(r.sample(range(1, 30), r.randint(5, 7)))]
        self.servers = ["fileshare", "erp", "mail"]
        names = ["rina", "avi.k", "tamar", "yossef", "lior", "michal", "gadi", "ruth", "eitan"]
        self._people(r.sample(names, len(self.workstations) + 1), "10.1.4")
        self.sync, self.tax = self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.tax}
        self.software = COMMON + r.sample(["taxcalc.exe", "ledger32.exe", "payroll_il.exe", "pdfstamp.exe"], 2)
        self.victim_user = m.choice(self.users)
        self.foothold = self.desk[self.victim_user]
        self.lateral_target = m.choice(["fileshare", "erp"])
        self.pool = self.drops = [self._outside_ip(m) for _ in range(2)]    # calls home and sends to one place
        self.programs = m.sample(["Invoice_4471.exe", "scan0093.js", "OneDriveSetup.exe", "pdfreader_upd.exe"], 2)

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(3, 5), self.software, self.sync)
        if r.random() < 0.10:                               # month-end upload to the tax office
            self._ok("transfer", host=r.choice(["fileshare", "erp"]), dst_ip=self.tax, bytes=r.randint(20_000_000, 120_000_000))
        if r.random() < 0.06:                               # Sunday morning: which password was it?
            u = r.choice(self.users)
            for i in range(r.randint(3, 6)):
                self._ok("auth", user=u, host=self.desk[u], src_ip=self.ip[u], success=False)
            self._ok("auth", user=u, host=self.desk[u], src_ip=self.ip[u], success=True)
        if r.random() < 0.05:                               # a stranger on the internet tries doors
            ip = self._outside_ip()
            for port in r.sample([22, 25, 80, 443, 445, 3389, 8080], r.randint(1, 6)):
                self._ok("conn", src_ip=ip, dst_host="mail", port=port)

    def play(self, stage, step, last):
        m, here, user = self.mind, self.foothold, self.victim_user
        if stage < 3 and (stage, step) != (0, 0):           # keeps calling home
            self._evil("transfer", host=here, dst_ip=self.pool[0], bytes=m.randint(2_000, 60_000))
        if stage == 0 and step == 0:                        # someone opened the attachment
            if here in self.isolated_hosts or user in self.disabled_accounts:
                self.stopped = True
                return
            self._evil("proc", host=here, user=user, name=self.malware)
            self._own(here)
        elif stage == 1:
            self._evil("proc", host=here, user=user, name=self.malware if step % 2 == 0 else m.choice(["net.exe", "whoami.exe"]))
            if last:
                self.stolen_accounts.add(self._account())
        elif stage == 2:                                    # looks around, one or two machines at a time
            for h in m.sample([h for h in self.workstations + self.servers if h != here], m.randint(1, 2)):
                self._evil("conn", src_ip=f"host:{here}", dst_host=h, port=m.choice([445, 3389]))
        elif stage == 3:
            if step == 0:
                self._take_server()
            else:
                self._evil("proc", host=here, user=self._account(), name=self.malware)
        elif stage == 4:
            self._send(15_000_000, 90_000_000)


class RemoteAgency(Office):
    """Office habits: logins from homes, hotels and phones with an old password; big uploads to
    clients from laptops; IT works with the same built-in tools the attacker uses."""
    NAME, START = "h2", (2, 8)
    STEPS, GAPS = (3, 3, 3, 2, 5), ([2, 3], [2, 3, 4], [2, 3, 4], [2, 3], [2, 3])

    def setup(self):
        r, m = self.rng, self.mind
        self.workstations = [f"lt-{n}" for n in r.sample(["amber", "basil", "cedar", "dune", "ember", "fjord", "grove", "haze"], r.randint(5, 7))]
        self.servers = ["vpn-gw", "crm", "nas", "wiki"]
        names = ["maya.r", "ido.s", "keren.b", "tom.l", "shira.g", "alon.w", "yael.d", "nir.p", "gali.h", "ron.z"]
        self._people(r.sample(names, r.randint(7, 9)), "192.168.4")
        self.home = {u: self._outside_ip() for u in self.users}
        self.sync, self.client = self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.client}
        self.traveller, self.old_phone, self.it = r.sample(self.users, 3)
        known = m.sample([u for u in self.users if u != self.it], 2)        # two passwords from an old leak
        self.stolen_accounts, self.victim_user = set(known), known[0]
        self.foothold = self.desk[self.victim_user]
        self.lateral_target = m.choice(["crm", "nas"])
        self.pool = [self._outside_ip(m) for _ in range(4)]
        self.drops = [self._outside_ip(m) for _ in range(2)]

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(2, 4), COMMON + ["slack.exe", "figma.exe", "zoom.exe"], self.sync)
        if r.random() < 0.5:                                # someone starts work from home
            u = r.choice(self.users)
            for _ in range(r.choice([0, 0, 0, 1, 1, 3])):
                self._ok("auth", user=u, host=self.desk[u], src_ip=self.home[u], success=False)
            self._ok("auth", user=u, host=self.desk[u], src_ip=self.home[u], success=True)
        if r.random() < 0.10:                               # another hotel, another address
            self.away = self._outside_ip()
            for ok in [False] * r.randint(0, 2) + [True]:
                self._ok("auth", user=self.traveller, host=self.desk[self.traveller], src_ip=self.away, success=ok)
        if r.random() < 0.15:                               # a phone that still has last month's password
            self._ok("auth", user=self.old_phone, host="vpn-gw", src_ip=self.home[self.old_phone], success=False)
        if r.random() < 0.12:                               # IT at work
            self._ok("proc", host=r.choice(self.workstations + self.servers), user=self.it, name=r.choice(["powershell.exe", "net.exe", "mstsc.exe"]))
            self._ok("auth", user=self.it, host=r.choice(self.servers), src_ip=f"host:{self.desk[self.it]}", success=True)
        if r.random() < 0.08:                               # finished work goes to a client
            self._ok("transfer", host=r.choice(self.workstations), dst_ip=self.client, bytes=r.randint(30_000_000, 200_000_000))

    def play(self, stage, step, last):
        m, here = self.mind, self.foothold
        if stage == 0:                                      # a look at the gateway, maybe a typo, then straight in
            user = self._account()
            if not last:
                self._evil("conn", src_ip=self.attacker_ip, dst_host="vpn-gw", port=m.choice([443, 3389, 22]))
                if m.random() < 0.6:
                    self._evil("auth", user=user, host="vpn-gw", src_ip=self.attacker_ip, success=False)
                return
            free = self._free([self.desk[user]]) or self._free(self.workstations)
            if not free:
                self.stopped = True
                return
            self._evil("auth", user=user, host=free[0], src_ip=self.attacker_ip, success=True)
            self._own(free[0])
        elif stage == 1:
            self._evil("proc", host=here, user=self._account(), name=m.choice(["powershell.exe", "net.exe", "nltest.exe"]))
        elif stage == 2:                                    # reads the wiki and tries a second person's password
            self._evil("conn", src_ip=f"host:{here}", dst_host=m.choice(["wiki", "crm", "nas"]), port=443)
            if last:
                second = [u for u in self._usable() if u != self.victim_user]
                self._evil("auth", user=(second or [self._account()])[0], host=self.lateral_target, src_ip=f"host:{here}", success=m.random() < 0.5)
        elif stage == 3:
            if step == 0:
                self._take_server()
            else:
                self._evil("proc", host=here, user=self._account(), name="powershell.exe")
        else:
            self._send(4_000_000, 18_000_000)


class Clinic(Office):
    """Office habits: a front-desk account used on many machines, a management server that visits
    every machine and rolls out new programs, and scans sent to an outside reading service."""
    NAME, SENDS_DATA, START = "h3", False, (2, 7)
    STEPS, GAPS = (5, 3, 2, 3, 4), ([1, 2, 3], [3, 4, 5], [1, 2], [1], [1])

    def setup(self):
        r, m = self.rng, self.mind
        self.workstations = [f"recep-{i}" for i in range(1, r.randint(2, 3) + 1)] + [f"exam-{i}" for i in range(1, r.randint(3, 5) + 1)]
        self.servers = ["emr", "pacs", "print-srv", "mgmt"]
        names = ["dr.levi", "dr.haddad", "nurse.orly", "nurse.sami", "dr.katz", "lab.ofir", "billing"]
        self._people(["frontdesk"] + r.sample(names, r.randint(5, 7)), "10.30.0")
        self.sync, self.reading = self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.reading}
        self.weak = m.sample(self.users, 2)                 # people who used the clinic's name as a password
        self.victim_user, self.foothold = self.weak[0], self.desk[self.weak[0]]
        self.lateral_target = m.choice(["emr", "pacs"])
        self.pool, self.drops = [self._outside_ip(m) for _ in range(m.randint(3, 5))], []
        self.programs = m.sample(["lockd.exe", "wupdmgr32.exe", "enc64.bin", "spoolsv_.exe", "msdtc-x.exe"], 3)

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(3, 5), COMMON + ["emr_client.exe", "dicomview.exe"], self.sync)
        if r.random() < 0.4:                                # the front desk is several people
            self._ok("auth", user="frontdesk", host=r.choice(self.workstations), src_ip=r.choice(sorted(self.ip.values())), success=r.random() > 0.2)
        if r.random() < 0.4:                                # opening a patient's scan
            self._ok("conn", src_ip=f"host:{r.choice(self.workstations)}", dst_host=r.choice(["pacs", "emr"]), port=r.choice([104, 443, 445]))
        if self.tick % 9 == 4:                              # inventory round
            for h in r.sample(self.workstations + self.servers[:3], 4):
                self._ok("conn", src_ip="host:mgmt", dst_host=h, port=5985)
        if r.random() < 0.04:                               # a new version for everybody
            name = r.choice(["emr_update_7.exe", "printer_fix.exe", "teams.exe"])
            for h in r.sample(self.workstations, 3):
                self._ok("auth", user="svc-deploy", host=h, src_ip="host:mgmt", success=True)
                self._ok("proc", host=h, user="svc-deploy", name=name)
        if r.random() < 0.12:
            self._ok("transfer", host="pacs", dst_ip=self.reading, bytes=r.randint(25_000_000, 160_000_000))

    def play(self, stage, step, last):
        m, here = self.mind, self.foothold
        if stage == 0:                                      # one guess per person, each round from the next address
            self.attacker_ip = self.pool[step % len(self.pool)]
            for u in m.sample(self.users, min(4, len(self.users))):
                self._evil("auth", mark_user=False, user=u, host=self.desk[u], src_ip=self.attacker_ip, success=False)
            if last:
                weak = [u for u in self.weak if u not in self.disabled_accounts and self._free([self.desk[u]])]
                if not weak:
                    self.stopped = True
                    return
                self.victim_user = weak[0]
                self.stolen_accounts.add(weak[0])
                self._evil("auth", user=weak[0], host=self.desk[weak[0]], src_ip=self.attacker_ip, success=True)
                self._own(self.desk[weak[0]])
        elif stage == 1:                                    # rests, then comes back for a short visit
            self._evil("auth", user=self._account(), host=here, src_ip=self.attacker_ip, success=True)
            if last:
                self._evil("group_change", user=self._account(), group="Administrators", host=here)
        elif stage == 2:                                    # makes sure nothing can be restored
            self._evil("proc", host=here, user=self._account(), name=m.choice(["vssadmin.exe", "wbadmin.exe"]))
        elif stage == 3:                                    # copies its program from machine to machine
            for h in m.sample(self._free(self.workstations + self.servers), min(2, len(self._free(self.workstations + self.servers)))):
                if h not in self.compromised_hosts:
                    self._evil("conn", src_ip=f"host:{here}", dst_host=h, port=445)
                    self._evil("auth", user=self._account(), host=h, src_ip=f"host:{here}", success=True)
                    self._own(h)
            self._evil("proc", host=here, user=self._account(), name=self.malware)
            self.foothold = here
        else:                                               # encrypts everywhere at once
            for h in sorted(self.compromised_hosts):
                self._evil("proc", host=h, user=self._account(), name=self.malware)


class SoftwareCompany(Office):
    """Office habits: a deploy robot that logs in everywhere from the build machine, home-made
    tools, on-call people who become administrators for a while, releases uploaded to a CDN."""
    NAME, START = "h4", (2, 8)
    STEPS, GAPS = (4, 3, 2, 3, 4), ([1, 2, 4], [1, 1, 4], [2, 3], [1, 2, 4], [1, 2, 3])

    def setup(self):
        r, m = self.rng, self.mind
        self.workstations = [f"mac-{n}" for n in sorted(r.sample(range(10, 60), r.randint(6, 8)))]
        self.servers = ["git", "staging", "customers-db", "grafana", "build-01"]
        devs = r.sample(["ana", "boaz", "chen", "dvir", "ella", "fadi", "gil", "hadas", "itay"], len(self.workstations) - 1)
        self.contractor = r.choice(["ext-marco", "ext-lena", "temp-dev2"])
        self._people(devs + [self.contractor], "10.8.2")
        self.sync, self.cdn = self._outside_ip(), self._outside_ip()
        self.partners = {self.sync, self.cdn}
        self.tools = COMMON + ["node", "python3", "docker", "terraform", "psql"] + [f"./{x}" for x in r.sample(["migrate", "loadtest", "seed-db", "fixperms"], 2)]
        self.victim_user, self.foothold = self.contractor, self.desk[self.contractor]
        self.stolen_accounts = {self.contractor}
        self.second = m.choice(devs)
        self.backdoor = m.choice(["svc-print", "svc-metrics", "backup2", "git-mirror"])
        self.lateral_target = m.choice(["customers-db", "git"])
        self.pool = [self._outside_ip(m) for _ in range(2)]
        self.drops = [self._outside_ip(m) for _ in range(3)]

    def _benign(self):
        r = self.rng
        self._everyday(r.randint(3, 5), self.tools, self.sync)
        if r.random() < 0.18:                               # a deploy
            for h in r.sample(["staging", "customers-db", "grafana", "git"], r.randint(1, 3)):
                self._ok("conn", src_ip="host:build-01", dst_host=h, port=22)
                self._ok("auth", user="deploy-bot", host=h, src_ip="host:build-01", success=True)
        if r.random() < 0.35:                               # developers go from their laptop to servers
            u = r.choice(self.users)
            h = r.choice(["git", "git", "staging", "grafana", "customers-db"])
            self._ok("conn", src_ip=f"host:{self.desk[u]}", dst_host=h, port=r.choice([22, 443]))
            if r.random() < 0.4:
                self._ok("auth", user=u, host=h, src_ip=f"host:{self.desk[u]}", success=r.random() > 0.15)
        if r.random() < 0.04:                               # on-call this week
            self._ok("group_change", user=r.choice(self.users[:-1]), group="Administrators", host="staging")
        if r.random() < 0.10:
            self._ok("transfer", host="build-01", dst_ip=self.cdn, bytes=r.randint(40_000_000, 250_000_000))

    def play(self, stage, step, last):
        m, here = self.mind, self.foothold
        if stage == 0:                                      # tries servers the contractor has no business with
            if step == 0:
                if here in self.isolated_hosts or self.contractor in self.disabled_accounts:
                    self.stopped = True
                    return
                self._own(here)
            h = m.choice(["customers-db", "grafana", "build-01", "git"])
            self._evil("conn", src_ip=f"host:{here}", dst_host=h, port=m.choice([22, 443, 5432]))
            self._evil("auth", user=self._account(), host=h, src_ip=f"host:{here}", success=False)
        elif stage == 1:                                    # found a colleague's key in the code
            if self.second not in self.disabled_accounts:
                self.stolen_accounts.add(self.second)
            user = self.second if self.second in self._usable() else self._account()
            self._evil("auth", user=user, host="git", src_ip=f"host:{here}", success=True)
            self._evil("proc", host=here, user=self._account(), name=m.choice(["psql", "python3", "nc"]))
        elif stage == 2:                                    # makes an account of its own
            if self.backdoor not in self.disabled_accounts:
                self.stolen_accounts.add(self.backdoor)
                if step == 0:
                    self._evil("group_change", user=self.backdoor, group="Administrators", host="git")
                    return
            self._evil("auth", user=self._account(), host="staging", src_ip=f"host:{here}", success=True)
        elif stage == 3:
            if self.backdoor in self._usable():
                self.victim_user = self.backdoor            # prefers the account nobody knows
            if step == 0:
                self._take_server()
            else:
                self._evil("proc", host=here, user=self._account(), name=m.choice(["psql", "tar"]))
        else:
            self._send(8_000_000, 40_000_000, turn=step)


OFFICES = {"h1": AccountingFirm, "h2": RemoteAgency, "h3": Clinic, "h4": SoftwareCompany}
