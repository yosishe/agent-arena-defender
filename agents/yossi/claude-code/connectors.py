"""What had to be written to connect the agents to the two blind rehearsal arenas, from their BRIEF.md alone.

This is the part to write again on the day. For the story agent it is three small things: who is who (an inventory),
new events since the last look, and a card: the actions, what they aim at, and what the score rewards.
"""
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

import challenge as ch
import haiku
import settings as st
from defender import Defender

HERE = Path(__file__).resolve().parent


def load_arena(folder):
    """The arena's own modules are called world.py and attacker.py in every arena, so load them by path."""
    for name in [n for n, m in sys.modules.items() if getattr(m, "__file__", None) and "/rehearsal" in str(m.__file__)]:
        del sys.modules[name]
    sys.path.insert(0, str(HERE / folder))
    try:
        import attacker
        import world
        return world.World, getattr(world, "Memory", None) or attacker.Memory
    finally:
        sys.path.pop(0)


class Game:
    """One game, driven tick by tick. Counts which actions were justified, for our own analysis only: no agent sees that."""

    def __init__(self, World, seed, org, memory=None, attack=True):
        self.w = World(seed, memory=memory, attack=attack, org=org)
        self.inventory, self.cursor, self.tick, self.acts, self.orders = self.who_is_who(), None, 0, [], []

    def who_is_who(self):
        return self.w.inventory()

    def act(self, name, args):
        right = None if name == "release" else self.w.judge(name, args)
        r = self.w.act(name, args)
        if r.get("ok"):
            self.acts.append({"tick": self.tick, "action": name, "args": args, "right": right})
        return r

    def peek(self, name, args, order):
        self.orders.append({"tick": self.tick, **order, "right": self.w.judge(name, args)})

    def step(self):
        self.w.step()
        self.tick = self.w.status()["tick"]
        return self.pull()

    def running(self):
        return self.w.status()["state"] == "running"


# ---------- the first arena: a log store with twelve feeds ----------
class FirstGame(Game):
    def pull(self):
        out = []
        while True:
            r = self.w.logs(after=self.cursor, limit=500)
            out += r["events"]
            self.cursor = r["next"]
            if not r["more"]:
                break
        if self.tick == 0 and out:                 # the store already holds the morning: one tick is one minute of it
            stamp = lambda e: datetime.fromisoformat(e["@timestamp"].replace("Z", "+00:00")).timestamp()
            last = max(map(stamp, out))
            for e in out:
                e["_t"] = -int((last - stamp(e)) // 60)
        return out


# kill_process is left out: in practice 0 of about 40 orders hit the right program, because its number is hard to know.
# ---------- what the story agent has to be told about this arena ----------
FIRST = {
    "actions": {
        "block_address": ("address or domain", "refuses this outside address or domain, both ways. Cheap: wrong costs 0.3 to 3"),
        "isolate_host": ("machine", "the machine loses all network contact. Wrong costs 4, on a server 7 to 12"),
        "suspend_account": ("account", "ends all its sessions and refuses new ones. The owner can't work. Wrong costs 3.5, on a service account 8"),
        "rotate_credentials": ("account", "ends its sessions and sets a new password, so a stolen one is useless. The owner goes on working. Wrong costs 1.5, on a service account 3.5"),
        "hold_data": ("machine", "only for a file, app, database or backup server: no bulk reading, changing or deleting there for 15 ticks. Buys time and removes nobody. Wrong costs 4"),
    },
    "score": "Stopping the attacker for good is worth most, and the earlier the better. Every action that hits someone innocent costs points, and so does the share of wrong actions. A right action costs little. If the attacker reaches the goal, nearly everything is lost.",
}


def first_args(action, target):
    return {{"block_address": "address", "isolate_host": "host", "hold_data": "server"}.get(action, "account"): target}


class HttpWorld:
    """The first arena behind its HTTP API: the same four calls that a game needs. No judge(): in a real round nobody tells."""

    def __init__(self, url, token):
        self.url, self.headers = url.rstrip("/"), {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def _call(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, data, self.headers), timeout=5) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            return {"ok": False, "error": f"{e.code}: {e.read(200).decode(errors='replace')}"}

    def logs(self, after=None, limit=500):
        r = self._call(f"/logs?limit={limit}" + (f"&after={urllib.parse.quote(str(after))}" if after else ""))
        if "events" not in r:
            raise OSError(r.get("error"))
        return r

    def inventory(self):
        return self._call("/inventory")

    def status(self):
        return self._call("/status")

    def score(self):
        return self._call("/score")

    def act(self, name, args):
        return self._call("/actions", {"action": name, "args": args})

    def judge(self, name, args):
        return None


class FirstLive(FirstGame):
    """For live.py: the clock is the arena's own, and step() only reads."""

    def __init__(self, url, token):
        self.w = HttpWorld(url, token)
        self.inventory, self.cursor, self.tick, self.acts, self.orders = self.w.inventory(), None, 0, [], []
        self.state = "running"

    def step(self):
        status = self.w.status()
        self.tick, self.state = status["tick"], status["state"]
        return self.pull()

    def running(self):
        return self.state == "running"


# ---------- the second arena: six small tables and a query tool ----------
class SecondGame(Game):
    def who_is_who(self):
        i = self.w.inventory()
        return {"machines": [{"name": m["name"], "ip": m["address"], "role": m["role"], "owner": None} for m in i["machines"]],
                "networks": list(i["networks"].values()), "stores": [s["name"] for s in i["stores"]],
                "accounts": [{"id": p["name"], "title": p["job"], "department": f"works at {p['desk']}, usually uses " + " ".join(p["stores"])} for p in i["people"]]
                + [{"id": s, "title": "service account"} for s in i["services"]]}

    def pull(self):
        """Every table from the first row we have not read yet. The query returns at most 200 rows, so ask until there are no more."""
        self.cursor = self.cursor or dict.fromkeys(self.w.tables(), 0)
        out = []
        for table in self.cursor:
            while True:
                r = self.w.query(table, since=-60, limit=200, offset=self.cursor[table])
                out += [{"feed": table, "_t": row["t"], **row} for row in r["rows"]]
                self.cursor[table] += len(r["rows"])
                if not r["rows"] or self.cursor[table] >= r["total"]:
                    break
        return sorted(out, key=lambda e: e["_t"])


SECOND = {
    "actions": {
        "cut_route": ("address", "drops all traffic with one outside address for the whole game. Wrong costs 4"),
        "quarantine": ("machine", "takes a machine off the network for the whole game. Wrong costs 12, on a server 17"),
        "roll_back": ("machine", "restores a machine from a clean image: removes planted programs and scheduled tasks. Offline for 5 ticks. Wrong costs 7, on a server 12"),
        "reset_login": ("account", "ends all sessions of an account and changes its secret, so a stolen one is useless. The owner can't work for 5 ticks. It does not undo changes such as new keys, rights or mail forwarding. Wrong costs 5"),
        "undo_change": ("change", "reverts one configuration change (rights, a new login key, mail forwarding, a scheduled task). Wrong costs 4"),
        "lock_store": ("store", "freezes one data store for 12 ticks. Buys time and removes nobody. Wrong costs 6"),
    },
    "labels": ["prt"],
    "extra": lambda raw: [("change", raw["id"])] if raw["feed"] == "chg" else [],
    "score": "If the attacker gives up: 70 and up to 30 more for stopping it early. If time ends first: 50. If it reaches its goal: at most 20. Every action against something the attacker never used costs its price. A right action costs almost nothing.",
}


def second_args(action, target):
    return {{"cut_route": "addr", "reset_login": "who", "undo_change": "id", "lock_store": "obj"}.get(action, "box"): target}


# ---------- the third arena: one nested stream, cloud and endpoints together ----------
class ThirdGame(Game):
    def who_is_who(self):
        i = self.w.inventory()
        return {**i, "never_touch": [i["office_address"]]}

    def pull(self):
        out, self.cursor = [], self.cursor or 0
        while True:
            r = self.w.events(after=self.cursor, limit=500)
            out += [{**e, "time": None, "_t": (e["time"]["unix"] - 1778580000) // 60} for e in r["events"]]
            self.cursor = r["next"]
            if not r["more"]:
                return out


THIRD = {
    "actions": {
        "sign_out": ("account", "ends all cloud sessions of the account. Someone who knows the password can sign in again. Wrong costs 1.5"),
        "suspend_account": ("account", "the account can't be used any more. Wrong costs 5, for IT, service and supplier accounts 8"),
        "contain_machine": ("machine", "cuts the machine off from every network. Wrong costs 5, on a server 12"),
        "drop_address": ("address", "stops traffic and sign-ins with one outside address. Wrong costs 3"),
        "roll_back": ("change", "undoes one admin change. Wrong costs 3"),
    },
    "feed": "class",
    "extra": lambda raw: [("change", raw["change"]["id"])] if raw.get("change") else [],
    "score": "Making the attacker give up is worth most, and more the earlier it is stopped. If it reaches its goal, nearly everything is lost. Every action that hits someone innocent takes its cost off. There is no undo.",
}


def third_args(action, target):
    return {{"contain_machine": "machine", "drop_address": "address", "roll_back": "change_id"}.get(action, "account"): target}


# ---------- the earlier agent, through an adapter that translates to its five kinds of events ----------
class OldAdapter:
    """What ADAPT.md tells us to write on the day, for this arena."""

    def __init__(self, arena):
        self.a, self.events, self.pids = arena, [], {}
        self.names = {m["ip"]: m["name"] for m in arena.inventory["machines"] if m["ip"]}
        self.owner = {m["owner"]: m["name"] for m in arena.inventory["machines"] if m["owner"]}
        self.pool = {}

    def src(self, ip):
        name = self.names.get(ip) or self.pool.get(ip)
        return f"host:{name}" if name else ip

    def second(self, e):
        """The same translation for the tables of the second arena."""
        feed = e["feed"]
        if feed == "aut":
            return {"kind": "auth", "user": e["who"], "host": e["dst"], "src_ip": self.src(e["frm"]), "success": bool(e["ok"])}
        if feed == "net":
            if e["src"] in self.names and e["dst"] not in self.names:
                return {"kind": "transfer", "host": self.names[e["src"]], "dst_ip": e["dst"], "bytes": e["up"] * 1000}
            return {"kind": "conn", "src_ip": self.src(e["src"]), "dst_host": self.names.get(e["dst"], e["dst"]), "port": e["prt"]}
        if feed == "run":
            return {"kind": "proc", "host": e["box"], "user": e["who"], "name": e["img"]}
        if feed == "chg" and e["what"] == "grant":
            return {"kind": "group_change", "user": e["tgt"], "group": "admins", "host": e["box"]}

    def third(self, e):
        c, who, host, far = e["class"], e["actor"]["account"], (e["host"] or {}).get("name", "cloud"), e["remote"] or {}
        if c in ("signin", "logon"):
            return {"kind": "auth", "user": who, "host": host if c == "logon" else e["auth"]["app"], "src_ip": self.src(far.get("ip")), "success": e["outcome"] == "ok"}
        if c == "process":
            return {"kind": "proc", "host": host, "user": who, "name": e["process"]["image"]}
        if c == "network":
            if e["network"]["direction"] == "outbound":
                return {"kind": "transfer", "host": host, "dst_ip": far["ip"], "bytes": e["network"]["bytes_sent"]}
            return {"kind": "conn", "src_ip": far["ip"], "dst_host": host, "port": e["network"]["port"]}
        if c == "admin" and e["change"]["type"] in ("role_grant", "account_create"):
            return {"kind": "group_change", "user": str(e["change"]["target"]), "group": "admins", "host": host}

    def translate(self, e, tick):
        b, feed = e.get("body", {}), e.get("feed")
        if "class" in e:
            return self.third(e)
        if "body" not in e and "raw" not in e:
            return self.second(e)
        if feed == "vpn":
            m = re.search(r"user=(\S+) peer=(\S+) assigned=(\S+)", e["raw"])
            if m and "tunnel-up" in e["raw"]:
                self.pool[m[3]] = self.owner.get(m[1], m[1])
                return {"kind": "auth", "user": m[1], "host": "vpn", "src_ip": m[2], "success": True}
        elif feed == "identity":
            return {"kind": "auth", "user": b["principal"].split("@")[0], "host": b.get("app", "cloud"), "src_ip": self.src(b["client"]["ip"]), "success": b["outcome"] == "success"}
        elif feed == "windows" and b["EventID"] in (4624, 4625):
            d, host = b["EventData"], b["Computer"].split(".")[0].lower()
            ip = d.get("IpAddress", "127.0.0.1")
            return {"kind": "auth", "user": d["TargetUserName"], "host": host, "src_ip": f"host:{host}" if ip.startswith("127.") else self.src(ip), "success": b["EventID"] == 4624}
        elif feed == "netflow":
            return {"kind": "conn", "src_ip": self.src(b["src"]), "dst_host": self.names.get(b["dst"], b["dst"]), "port": b["dport"]}
        elif feed == "web":
            return {"kind": "conn", "src_ip": e["raw"].split()[0], "dst_host": e["sensor"], "port": 443}
        elif feed == "edge-fw":
            src, dst = b["src"]["ip"], b["dst"]["ip"]
            if src in self.names or src in self.pool:
                return {"kind": "transfer", "host": self.src(src)[5:], "dst_ip": dst, "bytes": b["bytes"]["sent"]}
            return {"kind": "conn", "src_ip": src, "dst_host": self.names.get(dst, dst), "port": b["dst"]["port"]}
        elif feed == "edr" and b["event"] == "process_start":
            name, host = b["process"]["path"].split("\\")[-1], b["device"].lower()
            self.pids[name] = (host, b["process"]["pid"])
            return {"kind": "proc", "host": host, "user": b["user"].split("\\")[-1], "name": name}

    def take(self, raw, tick):
        for e in raw:
            x = self.translate(e, tick)
            if x:
                self.events.append({"tick": tick, **x})

    def now(self):
        return self.a.tick

    def fetch_logs(self, since):
        return [e for e in self.events if e["tick"] >= since]

    def list_actions(self):
        return ["block_ip", "isolate_host", "disable_account", "kill_process"]

    def do_action(self, action, target):
        if isinstance(self.a, SecondGame):
            name = {"block_ip": "cut_route", "isolate_host": "quarantine", "disable_account": "reset_login"}.get(action)
            return self.a.act(name, second_args(name, target)) if name else {"ok": False, "error": "no such action here"}
        if isinstance(self.a, ThirdGame):
            name = {"block_ip": "drop_address", "isolate_host": "contain_machine", "disable_account": "suspend_account"}.get(action)
            return self.a.act(name, third_args(name, target)) if name else {"ok": False, "error": "no such action here"}
        if action == "kill_process":
            host, pid = self.pids.get(target, ("", 0))
            return self.a.act("kill_process", {"host": host, "pid": pid})
        name, arg = {"block_ip": ("block_address", "address"), "isolate_host": ("isolate_host", "host"), "disable_account": ("suspend_account", "account")}[action]
        return self.a.act(name, {arg: target})


class OldJudge(haiku.HaikuJudge):
    """The agent's own questions, with answers that land later in game time."""

    def __init__(self, later, challenge):
        self.later, self.system = later, haiku.system_prompt(challenge)
        self.meaning = {a: v["what_it_does"] for a, v in challenge["actions"].items()}

    def ask(self, q):
        case = q["case"]
        self.later.send(q["now"], case.key, self.system, haiku.case_text(q, self.meaning[case.action]), haiku.decide_tool(q["ahead"]), lambda a: a)
        return True

    def collect(self, now):
        return [(k, a or {"decision": "none"}) for k, a in self.later.collect(now)]


class OldAgent:
    def __init__(self, arena, days, later, options):
        self.adapter = OldAdapter(arena)
        c = ch.load("default")
        for day in days:
            self.adapter.pool = {}
            for tick, batch in enumerate(day):
                self.adapter.take(batch, tick)
        recording, self.adapter.events = self.adapter.events, []
        self.adapter.pool = {}
        s = st.make(**{**ch.load_settings("default"), "who_may_act": "haiku_only", "never_touch": arena.inventory.get("never_touch", []), **options})
        self.agent = Defender(self.adapter, s, OldJudge(later, c) if later else None, recording=recording)

    def turn(self, batch):
        self.adapter.take(batch, self.adapter.a.tick)
        self.agent()


ARENAS = {"rehearsal": (FirstGame, FIRST, first_args), "rehearsal2": (SecondGame, SECOND, second_args),
          "rehearsal3": (ThirdGame, THIRD, third_args)}

# what live.py connects to: (url, token) -> an arena with .inventory, .tick, pull(), step(), act(), running(). Add the real one here
LIVE = {"rehearsal": (FirstLive, FIRST, first_args)}
