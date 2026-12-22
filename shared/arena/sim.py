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

Three rules make it closer to a real defence (also our guesses):
  delay     an action takes effect only `delay` ticks after the agent asks for it,
            standing for the time the agent spends thinking
  downtime  every tick that an innocent host, account or address stays cut off
            costs points, until the round ends, so cutting off everything is not free
  footholds one right action does not end the game. Once inside, the attacker holds
            hosts and a stolen password. It is contained only when it has lost them
            all; isolate its host while the password still works and it logs in again
            from another workstation
"""
import random
from dataclasses import dataclass, field

STAGES = ["recon", "initial_access", "privilege_escalation", "lateral_movement", "exfiltration"]
STEPS_PER_STAGE = {"recon": 3, "initial_access": 4, "privilege_escalation": 2,
                   "lateral_movement": 3, "exfiltration": 3}
ACTIONS = ["block_ip", "isolate_host", "disable_account", "kill_process"]
ATTACKERS = ["standard", "slow", "fast", "adaptive"]

HOSTS = ["ws-01", "ws-02", "ws-03", "srv-files", "srv-db"]
WORKSTATIONS = HOSTS[:3]
USERS = ["dana", "omer", "noa"]
OFFICE_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]
IT_SCANNER_IP = "10.0.0.50"
BACKUP_IP = "198.51.100.20"
KNOWN_SOFTWARE = ["chrome.exe", "outlook.exe", "excel.exe", "teams.exe"]
NEW_SOFTWARE = ["zoom.exe", "vscode.exe", "acrobat.exe"]
IT_ADMIN = "it-admin"

PACE = {"standard": 1, "slow": 3, "fast": 1, "adaptive": 1}       # ticks between attacker steps
STEPS_PER_TICK = {"standard": 1, "slow": 1, "fast": 2, "adaptive": 1}
ROUND_TICKS = 60          # downtime is counted until here, even if the round ends sooner
DOWNTIME_COST = 0.25      # points per tick for each innocent host, account or address cut off
WRONG_ACTION_COST = 10


@dataclass
class Result:
    stopped: bool
    stage_reached: str
    stage_index: int
    ticks: int
    false_positives: int
    actions: list = field(default_factory=list)
    downtime: int = 0     # innocent-thing-ticks of downtime, up to ROUND_TICKS

    @property
    def base_score(self) -> int:
        """Our own guess: 100 for containing in the first stage, 20 less for each later stage, 0 if missed."""
        if not self.stopped:
            return 0
        return round(100 * (len(STAGES) - self.stage_index) / len(STAGES))

    @property
    def score(self) -> int:
        """With costs for wrong actions and for downtime. Whether the real arena has them is unknown."""
        return max(0, round(self.base_score - WRONG_ACTION_COST * self.false_positives
                            - DOWNTIME_COST * self.downtime))

    @property
    def score_no_penalty(self) -> int:
        return self.base_score


class Simulation:
    def __init__(self, seed: int = 0, adaptive: bool = False, noise: float = 1.0,
                 attacker: str = None, busy: bool = False, delay: int = 0):
        self.rng = random.Random(seed)
        self.attacker = attacker or ("adaptive" if adaptive else "standard")
        if self.attacker not in ATTACKERS:
            raise ValueError(f"attacker must be one of {ATTACKERS}")
        self.adaptive = self.attacker == "adaptive"
        self.noise = noise
        self.busy = busy
        self.delay = delay
        self.tick = 0
        self.events = []
        self.blocked_ips = set()
        self.isolated_hosts = set()
        self.disabled_accounts = set()
        self.actions = []
        self.pending = []          # (due_tick, action, target)
        self.false_positives = 0
        self.innocent_down = {}    # thing -> tick it was cut off
        # attacker state
        self.attacker_ip = self._new_ip()
        self.exfil_ip = self._new_ip()
        self.attacker_ips = {self.attacker_ip, self.exfil_ip}   # every address the attacker ever used
        self.victim_user = self.rng.choice(USERS)
        self.foothold = self.rng.choice(WORKSTATIONS)
        self.lateral_target = "srv-files" if self.rng.random() < 0.5 else "srv-db"
        self.malware = self.rng.choice(["svc_update.exe", "winhlp.ps1", "sysmon_x.bin"])
        self.compromised_hosts = set()
        self.stolen_accounts = set()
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
        if self.delay:
            self.pending.append((self.tick + self.delay, action, target))
            return {"ok": True, "action": action, "target": target, "status": "pending",
                    "applies_at": self.tick + self.delay}
        self._apply(action, target)
        return {"ok": True, "action": action, "target": target, "status": "done"}

    def step_once(self):
        """Advance one tick: due actions take effect, then normal traffic and the attacker's steps."""
        if self.stopped or self.won:
            return
        self.tick += 1
        due = [p for p in self.pending if p[0] <= self.tick]
        self.pending = [p for p in self.pending if p[0] > self.tick]
        for _, action, target in due:
            self._apply(action, target)
        if self.stopped:
            return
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
        end = max(ROUND_TICKS, self.tick)
        downtime = sum(end - since for since in self.innocent_down.values())
        return Result(self.stopped, STAGES[min(self.stage_index, len(STAGES) - 1)],
                      self.stage_index, self.tick, self.false_positives, list(self.actions), downtime)

    # ---------- actions ----------
    def _apply(self, action, target):
        inside = self.stage_index >= 2 or (self.stage_index == 1 and self.compromised_hosts)
        if action == "block_ip":
            self.blocked_ips.add(target)
            harmful = target not in self.attacker_ips
            if harmful and (target.startswith("10.") or target == BACKUP_IP):
                self.innocent_down.setdefault(f"ip:{target}", self.tick)
        elif action == "isolate_host":
            self.isolated_hosts.add(target)
            harmful = target not in self.compromised_hosts
            if harmful:
                self.innocent_down.setdefault(f"host:{target}", self.tick)
        elif action == "disable_account":
            self.disabled_accounts.add(target)
            harmful = target != self.victim_user or self.stage_index < 1
            if harmful:
                self.innocent_down.setdefault(f"account:{target}", self.tick)
        else:  # kill_process
            harmful = target != self.malware
        if harmful:
            self.false_positives += 1
        self._effect(action, target, inside)

    def _effect(self, action, target, inside):
        stage = STAGES[self.stage_index]
        if not inside:
            # still outside: cutting the door is enough
            if action == "block_ip" and target == self.attacker_ip and not self.adaptive:
                self.stopped = True
            if action == "disable_account" and target == self.victim_user and self.stage_index >= 1:
                self.stopped = True
            return
        if action == "disable_account" and target in self.stolen_accounts:
            self.stolen_accounts.discard(target)      # its open sessions keep working
        if action == "isolate_host" and target in self.compromised_hosts:
            self.compromised_hosts.discard(target)
        if action == "kill_process" and target == self.malware and stage == "privilege_escalation":
            self.step = 0                             # must start the escalation again
        if action == "block_ip" and target == self.exfil_ip and stage == "exfiltration" and not self.adaptive:
            self.stopped = True                       # no way left to send the data out
            return
        if not self.compromised_hosts:
            self._try_reenter()

    def _try_reenter(self):
        """Lost every host. With a password that still works, log in again from another workstation."""
        usable = [u for u in self.stolen_accounts if u not in self.disabled_accounts]
        free = [h for h in WORKSTATIONS if h not in self.isolated_hosts]
        if self.attacker_ip in self.blocked_ips and self.adaptive:
            self.attacker_ip = self._new_ip()
            self.attacker_ips.add(self.attacker_ip)
        if not usable or not free or self.attacker_ip in self.blocked_ips:
            self.stopped = True
            return
        host = self.rng.choice(free)
        self._log("auth", user=usable[0], host=host, src_ip=self.attacker_ip, success=True)
        self.compromised_hosts.add(host)
        self.foothold = host

    # ---------- internals ----------
    def _new_ip(self):
        return f"203.0.113.{self.rng.randint(2, 250)}"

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
        host = self.rng.choice(WORKSTATIONS)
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
        here = self.foothold
        if stage == "recon":
            for _ in range(2 if slow else 5):
                self._log("conn", src_ip=self.attacker_ip, dst_host=self.rng.choice(HOSTS),
                          port=self.rng.choice([21, 22, 23, 80, 135, 139, 445, 1433, 3389, 5985]))
        elif stage == "initial_access":
            if self.victim_user in self.disabled_accounts:
                self.stopped = True
                return
            if here in self.isolated_hosts:          # the door it was trying is cut off: try another
                free = [h for h in WORKSTATIONS if h not in self.isolated_hosts]
                if not free:
                    self.stopped = True
                    return
                self.foothold = here = self.rng.choice(free)
            last = self.step == STEPS_PER_STAGE[stage] - 1
            tries = 1 if slow else 4
            for i in range(tries):
                self._log("auth", user=self.victim_user, host=here, src_ip=self.attacker_ip,
                          success=last and i == tries - 1)
            if last:
                self.compromised_hosts.add(here)
                self.stolen_accounts.add(self.victim_user)
        elif stage == "privilege_escalation":
            self._log("proc", host=here, user=self.victim_user, name=self.malware)
            if self.step == STEPS_PER_STAGE[stage] - 1:
                self._log("group_change", user=self.victim_user, group="Administrators", host=here)
        elif stage == "lateral_movement":
            targets = [h for h in HOSTS if h != here]
            if slow:
                targets = [self.lateral_target] if self.step == 0 else self.rng.sample(targets, 1)
            for h in targets:
                self._log("conn", src_ip=f"host:{here}", dst_host=h, port=445)
            self._log("auth", user=self.victim_user, host=self.lateral_target,
                      src_ip=f"host:{here}", success=True)
            if self.step == STEPS_PER_STAGE[stage] - 1 and self.lateral_target not in self.isolated_hosts:
                self.compromised_hosts.add(self.lateral_target)
        elif stage == "exfiltration":
            if self.adaptive and self.exfil_ip in self.blocked_ips:
                self.exfil_ip = self._new_ip()      # sends the data somewhere else
                self.attacker_ips.add(self.exfil_ip)
            source = self.lateral_target if self.lateral_target in self.compromised_hosts else here
            size = self.rng.randint(5_000_000, 15_000_000) if slow else self.rng.randint(50_000_000, 200_000_000)
            self._log("transfer", host=source, dst_ip=self.exfil_ip, bytes=size)
        self.step += 1
        if self.step >= STEPS_PER_STAGE[stage]:
            self.step = 0
            self.stage_index += 1
            if self.stage_index >= len(STAGES):
                self.stage_index = len(STAGES) - 1
                self.won = True
