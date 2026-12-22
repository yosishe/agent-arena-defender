"""The case file: code reads the logs and collects signs per account, host, address and program.

One sign alone often has an innocent explanation. Two different signs on the same target
rarely do. So the agent acts on two, and asks Haiku about one. A very wide scan or spread
counts as two signs by itself.
"""
import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field


# The fields each kind of event must have. The adapter translates the arena's own names to these.
FIELDS = {
    "auth": ("user", "host", "src_ip", "success"),
    "conn": ("src_ip", "dst_host", "port"),
    "proc": ("host", "user", "name"),
    "transfer": ("host", "dst_ip", "bytes"),
    "group_change": ("user", "group", "host"),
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
    def __init__(self, settings):
        self.s = settings
        self.nets = [ipaddress.ip_network(n) for n in settings["office_networks"]]
        self.history = []
        self.unreadable = 0
        self.known = defaultdict(set)          # account -> addresses it logged in from earlier, told to Haiku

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
        for e in self.history:
            if e["tick"] <= now - self.s["memory_ticks"] and e["kind"] == "auth" and e["success"]:
                self.known[e["user"]].add(e["src_ip"])
        self.history = [e for e in self.history if e["tick"] > now - self.s["memory_ticks"]]
        for e in events:
            if not self._readable(e):
                self.unreadable += 1           # one broken log line must not stop the defence
                continue
            self.history.append(e)

    @staticmethod
    def _readable(e):
        return (e.get("kind") in FIELDS and all(e.get(f) is not None for f in FIELDS[e["kind"]])
                and isinstance(e.get("tick"), int) and isinstance(e.get("bytes", 0), (int, float)))

    def cases(self):
        """{(action, target): Case}, rebuilt from the recent history every time."""
        found = {}

        def sign(action, target, name, text):
            found.setdefault((action, target), Case(action, target)).signs[name] = text

        ports, reached, sent = defaultdict(set), defaultdict(set), defaultdict(int)
        fails, attacked_from, worked = defaultdict(int), defaultdict(set), set()
        internal_logins = []
        for e in self.history:                 # first pass: count, and note what is suspicious by itself
            kind, src = e["kind"], str(e.get("src_ip", ""))
            if kind == "conn" and self.is_outside(src):
                ports[src].add(e["port"])
            elif kind == "conn" and src.startswith("host:"):
                reached[src[5:]].add(e["dst_host"])
            elif kind == "auth" and self.is_outside(src):
                pair = (e["user"], src)
                if not e["success"]:
                    fails[pair] += 1
                    attacked_from[e["user"]].add(src)
                else:
                    if fails[pair] >= 3 and pair not in worked:
                        sign("disable_account", e["user"], "login_after_failures",
                             f"logged in from {src} after {fails[pair]} failures from that same new address")
                    worked.add(pair)
            elif kind == "auth" and e["success"] and src.startswith("host:"):
                internal_logins.append((e["user"], src[5:], e["host"]))
            elif kind == "group_change" and e["group"].lower().startswith("admin"):
                sign("disable_account", e["user"], "became_admin", f"was added to {e['group']} on {e['host']}")
            elif kind == "proc" and e["name"] not in self.s["known_programs"]:
                sign("kill_process", e["name"], "unknown_program", f"not a known program, run by {e['user']} on {e['host']}")
                sign("disable_account", e["user"], "ran_unknown_program", f"ran an unknown program, {e['name']}")
            elif kind == "transfer" and self.is_outside(e["dst_ip"]):
                sent[(e["host"], e["dst_ip"])] += e["bytes"]

        for ip, p in ports.items():
            if len(p) >= 3:
                sign("block_ip", ip, "scan", f"touched {len(p)} different ports")
            if len(p) >= 5:
                sign("block_ip", ip, "wide_scan", "touched 5 or more ports")
        for user, addresses in attacked_from.items():
            strangers = [ip for ip in addresses if (user, ip) not in worked]
            total = sum(fails[(user, ip)] for ip in addresses)
            if total >= 3 and strangers:
                sign("disable_account", user, "guessed_from_outside",
                     f"{total} failed logins from outside, including an address that never logged in")
            if sum(fails[(user, ip)] for ip in strangers) >= 6:
                sign("disable_account", user, "guessed_hard", "6 or more failures from addresses that never logged in")
            if any(("block_ip", ip) in found for ip in addresses):
                sign("disable_account", user, "guessed_by_scanner", "failed logins from an address that also scanned us")
        for host, others in reached.items():
            if len(others) >= 3:
                sign("isolate_host", host, "spreading", f"opened connections to {len(others)} internal machines")
            if len(others) >= 4:
                sign("isolate_host", host, "spreading_wide", "4 or more machines, which no ordinary work explains")
        for user, from_host, to_host in internal_logins:
            if len(reached[from_host]) >= 3:
                sign("disable_account", user, MOVED, f"logged in to {to_host} from {from_host}, which is spreading to other machines")
        for user, from_host, _ in internal_logins:
            account = found.get(("disable_account", user))
            if account and set(account.signs) - {MOVED}:     # a reason of its own, not just this same movement
                sign("isolate_host", from_host, "suspicious_account", f"used by {user}, who has other signs of a stolen account")
        for (host, ip), total in sent.items():
            if total >= self.s["big_transfer_bytes"]:
                sign("block_ip", ip, "received_much", f"received {total // 1_000_000} MB from {host}")
                if ("isolate_host", host) in found:
                    sign("isolate_host", host, "sent_much", f"sent {total // 1_000_000} MB outside")
        return found

    def about(self, case, limit=12):
        """The latest events that mention the target, for Haiku to read."""
        names = {case.target, f"host:{case.target}"}
        if case.action == "kill_process":      # a program alone says little: show what its user did too
            names |= {e["user"] for e in self.history if e.get("name") == case.target}
        fields = ("user", "host", "src_ip", "dst_ip", "dst_host", "name")
        return [e for e in self.history if any(e.get(f) in names for f in fields)][-limit:]
