"""The case file: code reads the logs and collects signs per account, host, address and program.

One sign alone often has an innocent explanation. Two different signs on the same target
rarely do. So the agent acts on two, and asks Haiku about one. A very wide scan or spread
counts as two signs by itself.
"""
import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field

from habits import Habits, facts


# The fields each kind of event must have. The adapter translates the arena's own names to these.
FIELDS = {
    "auth": ("user", "host", "src_ip", "success"),
    "conn": ("src_ip", "dst_host", "port"),
    "proc": ("host", "user", "name"),
    "transfer": ("host", "dst_ip", "bytes"),
    "group_change": ("user", "group", "host"),
}
# How the facts in habits.py are told to Haiku.
IN_WORDS = {
    "account": "this account", "login_from": "this account from this address", "login_to": "this account on this machine",
    "works_at": "this account working from that machine", "path": "a connection between these two machines",
    "program": "this program", "upload_to": "sending data to this address", "admin": "an administrator change for this account",
}
MOVED = "moved_from_spreading_host"


@dataclass
class Case:
    action: str                                # what we would do about it
    target: str
    signs: dict = field(default_factory=dict)  # short name -> plain-English description

    @property
    def key(self):
        return (self.action, self.target)

    @property
    def points(self):
        return len(self.signs)


class CaseFile:
    def __init__(self, settings, recording=()):
        self.s = settings
        self.nets = [ipaddress.ip_network(n) for n in settings["office_networks"]]
        self.history = []                      # (event, which facts in it are new for this office)
        self.unreadable = 0
        self.known = defaultdict(set)          # account -> addresses it logged in from earlier, told to Haiku
        recording = [e for e in recording if self._readable(e)]
        self.recording, self._usual = recording, None
        for e in recording:
            if e["kind"] == "auth" and e["success"]:
                self.known[e["user"]].add(e["src_ip"])
        self.habits = Habits(recording, self.is_outside, settings["learn_ticks"])

    def is_outside(self, address):
        address = str(address or "")
        if not address or address.startswith("host:"):
            return False
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False                       # not an address we understand: never treat it as an attacker
        return not any(ip in net for net in self.nets)

    def add(self, events, now):
        old = [e for e, _ in self.history if e["tick"] <= now - self.s["memory_ticks"]]
        for e in old:
            if e["kind"] == "auth" and e["success"]:
                self.known[e["user"]].add(e["src_ip"])
        self.history = self.history[len(old):]
        for e in events:
            if self._readable(e):
                self.history.append((e, self.habits.new_in(e)))
            else:
                self.unreadable += 1           # one broken log line must not stop the defence

    @staticmethod
    def _readable(e):
        return (e.get("kind") in FIELDS and all(e.get(f) is not None for f in FIELDS[e["kind"]])
                and isinstance(e.get("tick"), int) and isinstance(e.get("bytes", 0), (int, float)))

    def cases(self):
        """{(action, target): Case}, rebuilt from the recent history every time."""
        found = {}

        def sign(action, target, name, text):
            found.setdefault((action, target), Case(action, target)).signs[name] = text

        def account(user, name, text):
            sign("disable_account", user, name, text)

        ports, reached, sent = defaultdict(set), defaultdict(set), defaultdict(list)
        fails, attacked_from, worked = defaultdict(int), defaultdict(set), set()
        tried, visited, refused = defaultdict(set), defaultdict(set), defaultdict(set)
        inside, new_paths, new_programs = [], defaultdict(set), defaultdict(set)
        for e, new in self.history:            # first pass: count, and note what is suspicious by itself
            kind, src = e["kind"], str(e.get("src_ip", ""))
            if kind in ("auth", "group_change") and "account" in new:
                account(e["user"], "new_account", "this account was never seen here before")
            if kind == "conn" and self.is_outside(src):
                ports[src].add(e["port"])
            elif kind == "conn" and src.startswith("host:"):
                if "path" in new or not self.habits.recorded:
                    reached[src[5:]].add(e["dst_host"])
                if "path" in new:
                    new_paths[src[5:]].add(e["dst_host"])
            elif kind == "auth" and self.is_outside(src):
                pair = (e["user"], src)
                if not e["success"]:
                    fails[pair] += 1
                    attacked_from[e["user"]].add(src)
                    tried[src].add(e["user"])
                else:
                    if fails[pair] >= 3 and pair not in worked:
                        account(e["user"], "login_after_failures",
                                f"logged in from {src} after {fails[pair]} failures from that same new address")
                    if "login_from" in new:
                        account(e["user"], "new_address", f"logged in from {src}, never used by this account before")
                        sign("isolate_host", e["host"], "entered", f"{e['user']} came in here from {src}, a new address")
                    worked.add(pair)
            elif kind == "auth" and src.startswith("host:"):
                if e["success"]:
                    inside.append((e["user"], src[5:], e["host"]))
                    if "login_to" in new:
                        visited[e["user"]].add(e["host"])
                    if "works_at" in new and self.habits.recorded:
                        sign("isolate_host", src[5:], "stranger_here", f"{e['user']} logged in to {e['host']} from here, and never worked from here before")
                else:
                    refused[(e["user"], src[5:])].add(e["host"])
            elif kind == "group_change" and "admin" in str(e["group"]).lower():
                if "admin" in new or not self.habits.recorded:
                    account(e["user"], "became_admin", f"was added to {e['group']} on {e['host']}")
            elif kind == "proc" and e["name"] not in self.s["known_programs"] and ("program" in new or not self.habits.recorded):
                sign("kill_process", e["name"], "unknown_program", f"never seen here before, run by {e['user']} on {e['host']}")
                account(e["user"], "ran_unknown_program", f"ran a program never seen here before, {e['name']}")
                if "program" in new:
                    new_programs[e["host"]].add(e["name"])
            elif kind == "transfer" and self.is_outside(e["dst_ip"]):
                sent[(e["host"], e["dst_ip"], "upload_to" in new)].append(e["bytes"])

        for ip, p in ports.items():
            if len(p) >= 3:
                sign("block_ip", ip, "scan", f"touched {len(p)} different ports")
            if len(p) >= 5:
                sign("block_ip", ip, "wide_scan", "touched 5 or more ports")
        for ip, users in tried.items():
            if len(users) >= 2:
                sign("block_ip", ip, "many_accounts", f"failed to log in to {len(users)} different accounts")
            if len(users) >= 3:
                sign("block_ip", ip, "spray", "failed to log in to 3 or more accounts")
        for user, addresses in attacked_from.items():
            strangers = [ip for ip in addresses if (user, ip) not in worked and ip not in self.known[user]]
            total = sum(fails[(user, ip)] for ip in addresses)
            if total >= 3 and strangers:
                account(user, "guessed_from_outside", f"{total} failed logins from outside, including an address that never logged in")
            if sum(fails[(user, ip)] for ip in strangers) >= 6:
                account(user, "guessed_hard", "6 or more failures from addresses that never logged in")
            if any(("block_ip", ip) in found and len(tried[ip]) < 3 for ip in addresses):
                account(user, "guessed_by_scanner", "failed logins from an address that also attacked others")
        for user, src in worked:
            if tried[src] - {user}:
                account(user, "sprayed_in", f"logged in from {src}, which failed to log in to other accounts")
            mine = found.get(("disable_account", user))
            if mine and {"new_address", "login_after_failures"} <= set(mine.signs):
                del mine.signs["new_address"]                # the same login, so one sign and not two
        for host, others in reached.items():
            if len(others) >= 3:
                sign("isolate_host", host, "spreading", f"opened connections to {len(others)} internal machines")
            if len(others) >= 4:
                sign("isolate_host", host, "spreading_wide", "4 or more machines, which no ordinary work explains")
        for host, others in new_paths.items():
            sign("isolate_host", host, "new_path", f"connected to {', '.join(sorted(others))} for the first time")
        for host, names in new_programs.items():
            sign("isolate_host", host, "new_program", f"ran programs never seen here before: {', '.join(sorted(names))}")
        for (host, ip, new), sizes in sent.items():
            total = sum(sizes)
            if new:
                sign("block_ip", ip, "new_destination", f"received data from {host}, never used here before")
                sign("isolate_host", host, "new_destination", f"sent data to {ip}, never used here before")
                if total >= self.s["big_transfer_bytes"] // 4 or len(sizes) >= 3:
                    sign("block_ip", ip, "keeps_receiving", f"{len(sizes)} transfers, {total // 1000} KB in total")
            elif total >= self.s["big_transfer_bytes"] and not self.habits.recorded:
                sign("block_ip", ip, "received_much", f"received {total // 1_000_000} MB from {host}")
                if ("isolate_host", host) in found:
                    sign("isolate_host", host, "sent_much", f"sent {total // 1_000_000} MB outside")
        for user, hosts in visited.items():
            account(user, "new_machine", f"logged in to {', '.join(sorted(hosts))} for the first time")
        for (user, host), hosts in refused.items():
            if len(hosts) >= 2:
                account(user, "refused_inside", f"was refused on {len(hosts)} machines from {host}")
        for (user, host), hosts in refused.items():
            if hosts & new_paths[host]:
                sign("isolate_host", host, "refused_from_here", f"{user} was refused on {', '.join(sorted(hosts))} from here")
        for user, from_host, to_host in inside:
            if len(reached[from_host]) >= 3:
                account(user, MOVED, f"logged in to {to_host} from {from_host}, which is spreading to other machines")
        for user, from_host, _ in inside:
            mine = found.get(("disable_account", user))
            own = set(mine.signs) - {MOVED} if mine else set()
            if len(own) >= 2:                                # a clear case of its own, not just this same movement
                sign("isolate_host", from_host, "suspicious_account", f"used by {user}, whose account looks stolen")
        return found

    def usual(self):
        """How often each sign shows up on an ordinary day: ({(action, sign): number of targets}, ticks).
        Learns from the first half of the recording and counts in the second. None without a recording."""
        if self._usual is None and self.recording:
            ticks = [e["tick"] for e in self.recording]
            middle = (min(ticks) + max(ticks)) // 2
            trial = CaseFile(self.s, [e for e in self.recording if e["tick"] <= middle])
            by_tick, targets = defaultdict(list), defaultdict(set)
            for e in self.recording:
                if e["tick"] > middle:
                    by_tick[e["tick"]].append(e)
            for tick in sorted(by_tick):
                trial.add(by_tick[tick], tick)
                for case in trial.cases().values():
                    for name in case.signs:
                        targets[(case.action, name)].add(case.target)
            self._usual = {k: len(v) for k, v in targets.items()}, max(ticks) - middle
        return self._usual

    def about(self, case, limit=12):
        """The latest events that mention the target, for Haiku to read. With a recording, each one also says
        what in it is usual here and what never happened before: Haiku can't know that, and guesses badly."""
        names = {case.target, f"host:{case.target}"}
        if case.action == "kill_process":      # a program alone says little: show what its user did too
            names |= {e["user"] for e, _ in self.history if e.get("name") == case.target}
        fields = ("user", "host", "src_ip", "dst_ip", "dst_host", "name")
        mine = [(e, new) for e, new in self.history if any(e.get(f) in names for f in fields)][-limit:]
        if not self.recording:
            return [e for e, _ in mine]
        return [{**e, **self._compared(e, new)} for e, new in mine]

    def _compared(self, e, new):
        if e["kind"] == "auth" and not e["success"]:
            return {}                          # a failed login is never "usual", even from a known account
        names = {f[0] for f in facts(e, self.is_outside)} - {"account"} | new
        return {label: ", ".join(IN_WORDS[n] for n in sorted(group))
                for label, group in (("never_before", names & new), ("usual_here", names - new)) if group}
