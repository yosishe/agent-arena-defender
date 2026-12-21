"""A small fake network under attack, for offline practice only.

Nothing here comes from the organizers. It is our own guess at the shape of
the real simulation: logs you can query, actions you can take, an attacker
that moves through stages, and a score at the end.
"""
import random
from dataclasses import dataclass, field

STAGES = ["recon", "initial_access", "privilege_escalation", "lateral_movement", "exfiltration"]
STEPS_PER_STAGE = {"recon": 3, "initial_access": 4, "privilege_escalation": 2,
                   "lateral_movement": 3, "exfiltration": 3}
ACTIONS = ["block_ip", "isolate_host", "disable_account", "kill_process"]

HOSTS = ["ws-01", "ws-02", "ws-03", "srv-files", "srv-db"]
USERS = ["dana", "omer", "noa"]
OFFICE_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]


@dataclass
class Result:
    stopped: bool
    stage_reached: str
    stage_index: int
    ticks: int
    false_positives: int
    actions: list = field(default_factory=list)

    @property
    def score(self) -> int:
        """Our own scoring guess: earlier stop is better, each false positive costs 10."""
        if not self.stopped:
            base = 0
        else:
            base = round(100 * (len(STAGES) - self.stage_index) / len(STAGES))
        return max(0, base - 10 * self.false_positives)


class Simulation:
    def __init__(self, seed: int = 0, adaptive: bool = False, noise: float = 1.0):
        self.rng = random.Random(seed)
        self.adaptive = adaptive
        self.noise = noise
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
        self.victim_user = self.rng.choice(USERS)
        self.foothold = self.rng.choice(HOSTS[:3])
        self.lateral_target = "srv-files" if self.rng.random() < 0.5 else "srv-db"
        self.malware = self.rng.choice(["svc_update.exe", "winhlp.ps1", "sysmon_x.bin"])
        self.stage_index = 0
        self.step = 0
        self.stopped = False
        self.won = False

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
            harmful = target in OFFICE_IPS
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
        """Advance one tick: benign traffic plus one attacker step."""
        if self.stopped or self.won:
            return
        self.tick += 1
        self._benign()
        self._attack()

    def run(self, defender=None, max_ticks: int = 40) -> Result:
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
                self._log("proc", host=host, user=user,
                          name=self.rng.choice(["chrome.exe", "outlook.exe", "excel.exe", "teams.exe"]))
            else:
                self._log("transfer", host=host, dst_ip="198.51.100.7", bytes=self.rng.randint(1_000, 400_000))

    def _blocked_source(self):
        if self.attacker_ip in self.blocked_ips:
            if self.adaptive and self.stage_index <= 1:
                self.attacker_ip = self._new_ip()   # the attacker learns and moves
                return False
            return True
        return False

    def _attack(self):
        stage = STAGES[self.stage_index]
        if stage in ("recon", "initial_access") and self._blocked_source():
            return
        if stage == "recon":
            for _ in range(5):
                self._log("conn", src_ip=self.attacker_ip, dst_host=self.rng.choice(HOSTS),
                          port=self.rng.choice([21, 22, 23, 80, 135, 139, 445, 1433, 3389, 5985]))
        elif stage == "initial_access":
            if self.victim_user in self.disabled_accounts:
                self.stopped = True
                return
            last = self.step == STEPS_PER_STAGE[stage] - 1
            for i in range(4):
                self._log("auth", user=self.victim_user, host=self.foothold, src_ip=self.attacker_ip,
                          success=last and i == 3)
        elif stage == "privilege_escalation":
            self._log("proc", host=self.foothold, user=self.victim_user, name=self.malware)
            if self.step == STEPS_PER_STAGE[stage] - 1:
                self._log("group_change", user=self.victim_user, group="Administrators", host=self.foothold)
        elif stage == "lateral_movement":
            for h in HOSTS:
                if h != self.foothold:
                    self._log("conn", src_ip=f"host:{self.foothold}", dst_host=h, port=445)
            self._log("auth", user=self.victim_user, host=self.lateral_target,
                      src_ip=f"host:{self.foothold}", success=True)
        elif stage == "exfiltration":
            self._log("transfer", host=self.lateral_target, dst_ip=self.exfil_ip,
                      bytes=self.rng.randint(50_000_000, 200_000_000))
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
        if action == "block_ip" and target == self.exfil_ip and stage == "exfiltration":
            self.stopped = True
