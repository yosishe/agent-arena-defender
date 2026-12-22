"""Games to tune on. All of them are our guesses, built on shared/arena/sim.py.

  practice  the shared practice arena
  hard      adds people working from home, strangers scanning the internet, a real promotion,
            and malware with the name of a normal program (from research/agents/design_check.py)
  varied    also changes how the attacker gets in, and every name and address, per seed. Employees
            use the servers from their own machines, so not all internal traffic is the attacker
  offices   four richer organisations with attackers who neither scan nor guess (offices.py)
  quiet     the varied office, and those four, for 100 ticks with no attacker at all.
            Every action here is a mistake

The held-out games are in heldout/arenas.py. Nothing was tuned on them.
"""
import copy
import random

from offices import OFFICES as RICH
from shared.arena.sim import ATTACKERS, HOSTS, USERS, WORKSTATIONS, Simulation


class HardArena(Simulation):
    def __init__(self, seed=0, attacker=None, **kw):
        self.patient = attacker == "patient"           # the slow attacker, twice as slow
        super().__init__(seed=seed, attacker="slow" if self.patient else attacker, **kw)
        self.turns = 0
        self.extra = random.Random(f"extra-{seed}")
        self.home = {u: f"192.0.2.{10 + i}" for i, u in enumerate(USERS)}
        self.malware = self.extra.choice(["teams.exe", "zoom.exe", "chrome.exe"])

    def _attack(self):
        self.turns += 1
        if not (self.patient and self.turns % 2):
            super()._attack()

    def _benign(self):
        super()._benign()
        r = self.extra
        if r.random() < 0.25:                          # remote work, with typing mistakes
            user = r.choice(USERS)
            ip = self.home[user] if r.random() < 0.8 else f"192.0.2.{r.randint(100, 250)}"
            host = r.choice(WORKSTATIONS)
            while r.random() < 0.4:
                self._log("auth", user=user, host=host, src_ip=ip, success=False)
            if r.random() < 0.85:                      # the rest give up and call IT
                self._log("auth", user=user, host=host, src_ip=ip, success=True)
        if r.random() < 0.10:                          # the internet scans everyone
            ip = f"198.18.0.{r.randint(1, 250)}"
            for _ in range(r.randint(1, 8)):
                self._log("conn", src_ip=ip, dst_host="srv-files", port=r.choice([22, 80, 443, 445, 3389, 8080]))
        if r.random() < 0.01:                          # a legitimate promotion
            self._log("group_change", user=r.choice(USERS), group="Administrators", host="srv-files")


class VariedArena(HardArena):
    """Another way in, per seed: guessing (as before), spraying one password over all accounts,
    a password that was already stolen, or an attacker who starts inside. All names change too."""
    WAYS = ["guess", "spray", "stolen", "inside"]

    def __init__(self, seed=0, way=None, quiet=False, **kw):
        super().__init__(seed=seed, **kw)
        self.quiet = quiet
        self.way = "nobody" if quiet else way or self.WAYS[seed % 4]
        pick = random.Random(f"names-{seed}")
        people = pick.sample(["maya", "ron", "lior", "gil", "tamar", "eden", "yael", "amit"], len(USERS))
        machines = pick.sample(["desk-a", "desk-b", "pc-07", "pc-12", "laptop-3", "vault", "erp", "nas-1"], len(HOSTS))
        self.names = dict(zip(USERS + HOSTS, people + machines))
        self.names["it-admin"] = pick.choice(["svc-admin", "root-ops", "helpdesk"])
        self.net = pick.choice(["192.168.4.", "172.20.1.", "10.0.0."])
        self.back = {v: k for k, v in self.names.items()}
        if self.way == "inside":                       # the attacker already has a machine and a password
            self.stage_index = 2
            self.compromised_hosts.add(self.foothold)
            self.stolen_accounts.add(self.victim_user)

    def _benign(self):
        super()._benign()
        r = self.extra
        if r.random() < 0.6:                           # people open files and databases from their own machine
            i = r.randrange(3)
            pc, server = WORKSTATIONS[i], r.choice(["srv-files", "srv-files", "srv-db"])
            self._log("conn", src_ip=f"host:{pc}", dst_host=server, port=445)
            if r.random() < 0.4:
                self._log("auth", user=USERS[i], host=server, src_ip=f"host:{pc}", success=True)

    def _attack(self):
        if self.quiet:
            return
        if self.way == "spray" and self.stage_index == 1:
            for user in USERS:                         # one try per account, from the attacker's address
                if user != self.victim_user and self.attacker_ip not in self.blocked_ips:
                    self._log("auth", user=user, host=self.foothold, src_ip=self.attacker_ip, success=False)
        if self.way == "stolen" and self.stage_index == 1 and self.step < 3 and not self._blocked_source():
            self.step = 3                              # no guessing: straight to the login that works
            mark = len(self.events)
            super()._attack()
            self.events[mark:] = [e for e in self.events[mark:] if not (e["kind"] == "auth" and not e["success"])]
            return
        super()._attack()

    # ---------- the defender sees and uses only the new names ----------
    def _rename(self, value, names):
        text = str(value)
        if text.startswith("host:"):
            return "host:" + names.get(text[5:], text[5:])
        if names is self.names and text.startswith("10.0.0."):
            return self.net + text[7:]
        if names is self.back and text.startswith(self.net):
            return "10.0.0." + text[len(self.net):]
        return names.get(text, value)

    def query_logs(self, **kw):
        return [{k: self._rename(v, self.names) if k in ("user", "host", "src_ip", "dst_host", "dst_ip") else v
                 for k, v in e.items()} for e in super().query_logs(**kw)]

    def take_action(self, action, target):
        return super().take_action(action, self._rename(target, self.back))


OFFICES = [dict(busy=False, noise=1.0), dict(busy=True, noise=3.0)]


KINDS = ["practice", "hard", "varied", "offices", "quiet"]


CLASSES = {"practice": Simulation, "hard": HardArena, "varied": VariedArena}


def games(kind, seeds):
    """Yields (attacker, make), where make(quiet=False) builds the game. With quiet=True it is the
    same office on another day, with no attacker: that is what a recording of normal work looks like."""
    def maker(cls, **kw):
        def make(quiet=False):
            return an_ordinary_day(cls, kw) if quiet else cls(**kw)
        # the same office with another attacker has the same ordinary day, so its recording is made once
        make.office = (cls.__name__, tuple(sorted((k, v) for k, v in kw.items() if k != "attacker")))
        return make

    for seed in seeds:
        if kind == "offices":
            for name, cls in RICH.items():
                yield name, maker(cls, seed=seed)
            continue
        for office in OFFICES:
            if kind == "quiet":
                yield "nobody", maker(VariedArena, seed=seed, quiet=True, attacker="standard", **office)
                continue
            for attacker in ATTACKERS + ([] if kind == "practice" else ["patient"]):
                yield attacker, maker(CLASSES[kind], seed=seed, attacker=attacker, **office)
        if kind == "quiet":
            for name, cls in RICH.items():
                yield "nobody", maker(cls, seed=seed + 50_000, quiet=True)


def an_ordinary_day(cls, kw):
    game = cls(**{**kw, "quiet": True}) if cls not in (Simulation, HardArena) else cls(**kw)
    game.rng = random.Random(f"ordinary day {kw.get('seed')}")
    if hasattr(game, "extra"):
        game.extra = random.Random(f"ordinary extra {kw.get('seed')}")
    game._attack = lambda: None
    return game


_recordings = {}


def recording(make, ticks=150):
    """The logs of an ordinary day in the same office, before the game."""
    key = getattr(make, "office", None)
    if key is None or key not in _recordings:
        game = make(quiet=True)
        for _ in range(ticks):
            game.step_once()
        log = game.query_logs(limit=1_000_000)
        if key is None:
            return log
        _recordings[key] = log
    return _recordings[key]


def is_right(sim, action, target):
    """Would the arena count this action as right, now? Tries it on a copy. Only a practice arena can tell."""
    trial = copy.copy(sim)                             # cheap copy: share the logs, copy the state
    for name, value in vars(sim).items():
        if isinstance(value, (set, dict)) or (isinstance(value, list) and name != "events"):
            setattr(trial, name, copy.copy(value))
    vars(trial).pop("_apply", None)                    # the benchmark's recorder belongs to the real game
    trial.events, trial.rng = [], copy.deepcopy(sim.rng)
    trial.delay, before = 0, trial.false_positives
    trial.take_action(action, target)
    return trial.false_positives == before
