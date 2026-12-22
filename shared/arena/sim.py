"""A small fake network under attack, for offline practice only.

Nothing here comes from the organizers. It is our own guess at the shape of
the real simulation: logs you can query, actions you can take, an attacker
that moves through stages, and a score at the end.

Four attacker styles (all our guesses):
  standard  one step per tick, loud enough for simple rules
  slow      one step every 3 ticks, few events per step, small transfers out
  fast      two steps per tick, so there is less time to react
  adaptive  changes address when blocked, also for the data it sends out

A "busy" office adds normal activity that looks suspicious: an employee who
forgot a password, an IT scanner, a nightly backup, new software, and an IT
admin changing group membership. Acting on these counts as a wrong action.
"""
import random
from dataclasses import dataclass, field

STAGES = ["recon", "initial_access", "privilege_escalation", "lateral_movement", "exfiltration"]
STEPS_PER_STAGE = {"recon": 3, "initial_access": 4, "privilege_escalation": 2,
                   "lateral_movement": 3, "exfiltration": 3}
ACTIONS = ["block_ip", "isolate_host", "disable_account", "kill_process"]
ATTACKERS = ["standard", "slow", "fast", "adaptive"]

HOSTS = ["ws-01", "ws-02", "ws-03", "srv-files", "srv-db"]
USERS = ["dana", "omer", "noa"]
OFFICE_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]
IT_SCANNER_IP = "10.0.0.50"
BACKUP_IP = "198.51.100.20"
KNOWN_SOFTWARE = ["chrome.exe", "outlook.exe", "excel.exe", "teams.exe"]
NEW_SOFTWARE = ["zoom.exe", "vscode.exe", "acrobat.exe"]
IT_ADMIN = "it-admin"

PACE = {"standard": 1, "slow": 3, "fast": 1, "adaptive": 1}       # ticks between attacker steps
STEPS_PER_TICK = {"standard": 1, "slow": 1, "fast": 2, "adaptive": 1}


@dataclass
class Result:
    stopped: bool
    stage_reached: str
    stage_index: int
    ticks: int
    false_positives: int
    actions: list = field(default_factory=list)

    @property
    def base_score(self) -> int:
        """Our own guess: 100 for stopping in the first stage, 20 less for each later stage, 0 if missed."""
        if not self.stopped:
            return 0
        return round(100 * (len(STAGES) - self.stage_index) / len(STAGES))

    @property
    def score(self) -> int:
        """With a penalty of 10 for each wrong action. Whether the real arena has one is unknown."""
        return max(0, self.base_score - 10 * self.false_positives)

    @property
    def score_no_penalty(self) -> int:
        return self.base_score


class Simulation:
    def __init__(self, seed: int = 0, adaptive: bool = False, noise: float = 1.0,
                 attacker: str = None, busy: bool = False):
        self.rng = random.Random(seed)
        self.attacker = attacker or ("adaptive" if adaptive else "standard")
        if self.attacker not in ATTACKERS:
            raise ValueError(f"attacker must be one of {ATTACKERS}")
        self.adaptive = self.attacker == "adaptive"
        self.noise = noise
        self.busy = busy
        self.tick = 0
        self.events = []
        self.blocked_ips = set()
        self.isolated_hosts = set()
        self.disabled_accounts = set()
        self.actions = []
        self.false_positives = 0
        # attacker state
        self.attacker_ip = self._new_ip()
        self.exfil_ip = self._new_ip()
        self.attacker_ips = {self.attacker_ip, self.exfil_ip}   # every address the attacker ever used
        self.victim_user = self.rng.choice(USERS)
        self.foothold = self.rng.choice(HOSTS[:3])
        self.lateral_target = "srv-files" if self.rng.random() < 0.5 else "srv-db"
        self.malware = self.rng.choice(["svc_update.exe", "winhlp.ps1", "sysmon_x.bin"])
        self.stage_index = 0
        self.step = 0
        self.stopped = False
        self.won = False
        self.timeline = []   # (tick, stage) each time the attacker starts a stage: ground truth for the debrief

    def truth(self) -> dict:
        """What really happened. Only the practice arena knows this; the real one will not tell us."""
        return {"attacker": self.attacker, "victim_user": self.victim_user, "foothold": self.foothold,
                "lateral_target": self.lateral_target, "malware": self.malware,
                "attacker_ips": sorted(self.attacker_ips), "timeline": list(self.timeline),
                "stopped": self.stopped, "won": self.won}

    # ---------- public API, shaped like what we expect from the organizers ----------
    def query_logs(self, since: int = 0, kind: str = None, host: str = None, limit: int = 200):
        out = [e for e in self.events if e["tick"] >= since
               and (kind is None or e["kind"] == kind)
               and (host is None or e.get("host") == host or e.get("dst_host") == host)]
        return out[-limit:]

    def list_actions(self):
        return list(ACTIONS)

    def take_action(self, action: str, target: str) -> dict:
        if action not in ACTIONS:
            return {"ok": False, "error": f"unknown action {action}"}
        self.actions.append({"tick": self.tick, "action": action, "target": target})
        if action == "block_ip":
            self.blocked_ips.add(target)
            harmful = target not in self.attacker_ips
        elif action == "isolate_host":
            self.isolated_hosts.add(target)
            harmful = target not in self._attacker_hosts()
        elif action == "disable_account":
            self.disabled_accounts.add(target)
            harmful = target != self.victim_user or self.stage_index < 1
        else:  # kill_process
            harmful = target != self.malware
        if harmful:
            self.false_positives += 1
        self._check_contained(action, target)
        return {"ok": True, "action": action, "target": target}

    def step_once(self):
        """Advance one tick: normal traffic plus the attacker's steps for this tick."""
        if self.stopped or self.won:
            return
        self.tick += 1
        self._benign()
        if self.busy:
            self._busy_office()
        if self.tick % PACE[self.attacker] == 0:
            for _ in range(STEPS_PER_TICK[self.attacker]):
                if not (self.stopped or self.won):
                    self._attack()

    def run(self, defender=None, max_ticks: int = 100) -> Result:
        while not (self.stopped or self.won) and self.tick < max_ticks:
            self.step_once()
            if defender is not None and not (self.stopped or self.won):
                defender(self)
        return Result(self.stopped, STAGES[min(self.stage_index, len(STAGES) - 1)],
                      self.stage_index, self.tick, self.false_positives, list(self.actions))

    # ---------- internals ----------
    def _new_ip(self):
        return f"203.0.113.{self.rng.randint(2, 250)}"

    def _attacker_hosts(self):
        hosts = set()
        if self.stage_index >= 1:
            hosts.add(self.foothold)
        if self.stage_index >= 3 and self.step >= 2 or self.stage_index >= 4:
            hosts.add(self.lateral_target)
        return hosts

    def _log(self, kind, **kw):
        self.events.append({"tick": self.tick, "kind": kind, **kw})

    def _benign(self):
        for _ in range(int(3 * self.noise)):
            r = self.rng.random()
            user = self.rng.choice(USERS)
            ip = self.rng.choice(OFFICE_IPS)
            host = self.rng.choice(HOSTS)
            if r < 0.35:
                ok = self.rng.random() > 0.1
                self._log("auth", user=user, host=host, src_ip=ip, success=ok)
            elif r < 0.6:
                self._log("conn", src_ip=ip, dst_host=host, port=self.rng.choice([443, 445, 3389]))
            elif r < 0.85:
                self._log("proc", host=host, user=user, name=self.rng.choice(KNOWN_SOFTWARE))
            else:
                self._log("transfer", host=host, dst_ip="198.51.100.7", bytes=self.rng.randint(1_000, 400_000))

    def _busy_office(self):
        """Normal activity that looks like an attack. One such event in about a third of the ticks."""
        if self.rng.random() > 0.35:
            return
        kind = self.rng.choice(["forgot_password", "it_scan", "backup", "new_software", "admin_change"])
        user = self.rng.choice(USERS)
        host = self.rng.choice(HOSTS[:3])
        if kind == "forgot_password":
            ip = self.rng.choice(OFFICE_IPS)
            for _ in range(self.rng.randint(3, 5)):
                self._log("auth", user=user, host=host, src_ip=ip, success=False)
            self._log("auth", user=user, host=host, src_ip=ip, success=True)
        elif kind == "it_scan":
            for h in self.rng.sample(HOSTS, 3):
                for port in self.rng.sample([22, 80, 135, 443, 445, 3389, 5985], 3):
                    self._log("conn", src_ip=IT_SCANNER_IP, dst_host=h, port=port)
        elif kind == "backup":
            self._log("transfer", host="srv-files", dst_ip=BACKUP_IP,
                      bytes=self.rng.randint(30_000_000, 90_000_000))
        elif kind == "new_software":
            self._log("proc", host=host, user=user, name=self.rng.choice(NEW_SOFTWARE))
        else:
            self._log("group_change", user=IT_ADMIN, group="Administrators", host="srv-db")

    def _blocked_source(self):
        if self.attacker_ip in self.blocked_ips:
            if self.adaptive and self.stage_index <= 1:
                self.attacker_ip = self._new_ip()   # the attacker learns and moves
                self.attacker_ips.add(self.attacker_ip)
                return False
            return True
        return False

    def _attack(self):
        stage = STAGES[self.stage_index]
        slow = self.attacker == "slow"
        if not self.timeline or self.timeline[-1][1] != stage:
            self.timeline.append((self.tick, stage))
        if stage in ("recon", "initial_access") and self._blocked_source():
            return
        if stage == "recon":
            for _ in range(2 if slow else 5):
                self._log("conn", src_ip=self.attacker_ip, dst_host=self.rng.choice(HOSTS),
                          port=self.rng.choice([21, 22, 23, 80, 135, 139, 445, 1433, 3389, 5985]))
        elif stage == "initial_access":
            if self.victim_user in self.disabled_accounts:
                self.stopped = True
                return
            last = self.step == STEPS_PER_STAGE[stage] - 1
            tries = 1 if slow else 4
            for i in range(tries):
                self._log("auth", user=self.victim_user, host=self.foothold, src_ip=self.attacker_ip,
                          success=last and i == tries - 1)
        elif stage == "privilege_escalation":
            self._log("proc", host=self.foothold, user=self.victim_user, name=self.malware)
            if self.step == STEPS_PER_STAGE[stage] - 1:
                self._log("group_change", user=self.victim_user, group="Administrators", host=self.foothold)
        elif stage == "lateral_movement":
            targets = [h for h in HOSTS if h != self.foothold]
            if slow:
                targets = [self.lateral_target] if self.step == 0 else self.rng.sample(targets, 1)
            for h in targets:
                self._log("conn", src_ip=f"host:{self.foothold}", dst_host=h, port=445)
            self._log("auth", user=self.victim_user, host=self.lateral_target,
                      src_ip=f"host:{self.foothold}", success=True)
        elif stage == "exfiltration":
            if self.adaptive and self.exfil_ip in self.blocked_ips:
                self.exfil_ip = self._new_ip()      # sends the data somewhere else
                self.attacker_ips.add(self.exfil_ip)
            size = self.rng.randint(5_000_000, 15_000_000) if slow else self.rng.randint(50_000_000, 200_000_000)
            self._log("transfer", host=self.lateral_target, dst_ip=self.exfil_ip, bytes=size)
        self.step += 1
        if self.step >= STEPS_PER_STAGE[stage]:
            self.step = 0
            self.stage_index += 1
            if self.stage_index >= len(STAGES):
                self.stage_index = len(STAGES) - 1
                self.won = True

    def _check_contained(self, action, target):
        stage = STAGES[self.stage_index]
        if stage in ("recon", "initial_access") and action == "block_ip" and target == self.attacker_ip:
            if not self.adaptive:
                self.stopped = True
        if action == "disable_account" and target == self.victim_user and self.stage_index >= 1:
            self.stopped = True
        if action == "kill_process" and target == self.malware and stage == "privilege_escalation":
            self.stopped = True
        if action == "isolate_host" and target in self._attacker_hosts():
            self.stopped = True
        if action == "block_ip" and target == self.exfil_ip and stage == "exfiltration" and not self.adaptive:
            self.stopped = True
