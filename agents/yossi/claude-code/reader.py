"""Reads logs of any format, and says what is new compared with ordinary days.

Nothing here knows the arena's field names. Every event is flattened to its fields, each value is recognised
(a machine, an account, an outside address, a label, a number), and every value and pair of values is compared
with the recorded days. How surprising "new" is, is measured too: the recorded days are compared with each other,
so a field where something new appears all the time (a web visitor, a message id) counts for little by itself.
"""
import ipaddress
import math
import re
from collections import Counter, defaultdict

IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
TIME = re.compile(r"^\[?\d{2,4}[-/]\w{2,3}[-/]\d{2,4}[T: ]")
PAIR = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")
KINDS = {"event", "eventid", "event_id", "op", "action", "type", "outcome", "verdict", "state", "result", "status", "kind", "ok", "success", "logontype"}
SKIP = {"id", "@timestamp", "timestamp", "time", "ts", "t", "tick", "at", "message_id", "_t"}
OWN = 0.5                                          # how much of its ordinary noise is taken off
REPEAT = 0                                         # what a second event of the same sort adds, next to the first. Measured: 0 is best
WINDOW = 12                                        # ticks, for bursts and for one source reaching many targets


class Network:
    """Who is who. inventory = {"machines": [{"name", "ip", "owner", ...}], "accounts": [...], "networks": [cidr, ...]}
    and, where there are any, "stores": names of data stores."""

    def __init__(self, inventory):
        self.machines = {m["name"].lower(): m for m in inventory["machines"]}
        self.by_ip = {m["ip"]: m["name"].lower() for m in inventory["machines"] if m.get("ip")}
        self.laptop = {m["owner"].lower(): m["name"].lower() for m in inventory["machines"] if m.get("owner")}
        self.accounts = {str(a["id"] if isinstance(a, dict) else a).lower() for a in inventory["accounts"]}
        self.nets = [ipaddress.ip_network(n["cidr"] if isinstance(n, dict) else n) for n in inventory["networks"]]
        self.stores = {s.lower() for s in inventory.get("stores", ())}
        self.lent = {}                             # an inside address given for one session -> the account that got it

    def address(self, ip):
        if ip in self.by_ip:
            return "machine", self.by_ip[ip]
        try:
            x = ipaddress.ip_address(ip)
        except ValueError:
            return "label", ip
        if x.is_loopback:
            return "label", "itself"
        if any(x in n for n in self.nets) or (x.is_private and not str(x).startswith(("192.0.2.", "198.18.", "198.19.", "198.51.100.", "203.0.113."))):
            who = self.lent.get(ip)
            return ("machine", self.laptop.get(who, f"device-of-{who}")) if who else ("inside", ip)
        return "address", ip

    def name(self, v):
        """The kind of a word, and its one spelling."""
        low = v.lower().strip()
        if IP.fullmatch(low):
            return self.address(low)
        for x in (low, low.split("\\")[-1], low.split("@")[0], low.split(".")[0]):
            if x in self.machines:
                return "machine", x
            if x in self.accounts:
                return "account", x
            if x in self.stores:
                return "store", x
        if re.fullmatch(r"[\w-]+(\.[\w-]+)+", low) and not re.search(r"\.(exe|dll|zip|ps1|bat|docx?|xlsx?|pdf|js|msi|tmp|txt|7z|rar|aspx|php)$", low) and not low[0].isdigit():
            return "domain", low
        return "label", v

    def lend(self, fields):
        """'assigned=10.1.9.7 user=dana': from now on this address is dana's machine."""
        inside = [v for _, k, v in fields if k == "inside"]
        who = {v for _, k, v in fields if k == "account"}
        given = any(re.search("assign|lease|lent|given", p.lower()) for p, k, _ in fields if k == "inside")
        if given and len(inside) == 1 and len(who) == 1:
            self.lent[inside[0]] = who.pop()


def shape(text):
    """The same text with long numbers and random parts blanked, so two runs of one command look alike."""
    text = re.sub(r"\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b", "#", text, flags=re.I)
    return re.sub(r"\d{4,}|(?<=[_\-.])\d+|\d+(?=[_\-])", "#", text)[:160]


def folders(v):
    """'\\\\fs01\\hr\\2188-Plan' -> its first two parts, so "dana opened something in hr" can be new even if every file name is."""
    parts = [x for x in re.split(r"[\\/]+", v) if x]
    return "/".join(parts[:2]).lower() if len(parts) >= 3 else None


def flatten(value, path=""):
    if isinstance(value, dict):
        for k, v in value.items():
            if k.lower() not in SKIP:
                yield from flatten(v, f"{path}.{k}" if path else k)
    elif isinstance(value, list):
        for v in value[:6]:
            yield from flatten(v, path)
    elif value is not None and value != "":
        yield path, value


class Reader:
    def __init__(self, inventory, days, feed="feed", labels=(), extra=None):
        """days: recorded ordinary days, each a list with the events of every tick. labels: number fields that are names, such as a port.
        extra(raw event) -> [(kind, value)]: things an action can aim at that are not a machine, account or address."""
        self.labels, self.extra = {x.lower() for x in labels}, extra or (lambda raw: [])
        self.net, self.feed = Network(inventory), feed
        read = []
        for day in days:
            self.net.lent = {}
            read.append([self.read(e, tick) for tick, batch in enumerate(day) for e in batch])
        self.net.lent = {}
        self.days = len(days)
        self._learn(read)

    # ---------- one event ----------
    def read(self, e, tick):
        fields, numbers = [], []
        for path, v in flatten(e):
            last = path.split(".")[-1].lower()
            if last == self.feed:
                continue
            if last in ("raw", "message", "msg", "line") and isinstance(v, str):
                rest = v
                for k, w in PAIR.findall(v):
                    fields.append((k, *self.net.name(w.strip('"')))) if not re.fullmatch(r"[\d.]+", w) or IP.fullmatch(w) else numbers.append((k, float(w)))
                rest = PAIR.sub("", rest)
                for ip in IP.findall(rest):
                    fields.append(("ip", *self.net.address(ip)))
                rest = re.sub(r"\[[^\]]*\]", "", IP.sub("", rest))
                quoted = re.findall(r'"([^"]*)"', rest)
                for i, w in enumerate([*quoted, re.sub(r'"[^"]*"', "", rest).strip(" -")]):
                    if w.strip(" -"):
                        fields.append((f"text{i}", "label", shape(w.strip())))
            elif isinstance(v, bool):
                fields.append((path, "label", str(v)))
            elif isinstance(v, (int, float)):
                (fields.append((path, "label", str(v))) if last in KINDS or last in self.labels or last.endswith("port") and v < 49152 else
                 numbers.append((path, float(v))) if not last.endswith(("port", "pid")) else None)
            elif not TIME.match(v):
                kind, name = self.net.name(v)
                fields.append((path, kind, shape(name) if kind == "label" else name))
        tick = e.get("_t", tick) if isinstance(e, dict) else tick      # an adapter may say when it really happened
        self.net.lend(fields)
        fields = [(p, *self.net.address(v)) if k == "inside" else (p, k, v) for p, k, v in fields]
        for p, k, v in list(fields):
            if k == "label" and folders(v):
                fields.append((p + ".folder", "folder", folders(v)))
        what = "/".join([str(e.get(self.feed, "")), *(v for p, k, v in fields if p.split(".")[-1].lower() in KINDS and k == "label")])[:80]
        return {"tick": tick, "what": what, "fields": fields, "numbers": numbers, "raw": e,
                "who": list(dict.fromkeys((k, v) for _, k, v in fields if k in ("machine", "account", "address", "domain", "store"))) + [tuple(w) for w in self.extra(e)]}

    # ---------- what can be new in it: {type of fact: fact} ----------
    @staticmethod
    def facts(x):
        what, f = x["what"], x["fields"]
        out = [((what,), (what,))]
        for i, (p, k, v) in enumerate(f):
            out.append(((what, p), (what, p, v)))
            for q, _, w in f[i + 1:]:
                if (p, v) != (q, w):
                    out.append(((what, p, q), (what, p, v, q, w)))
        who = [w for w in x["who"] if w[0] in ("machine", "account", "address", "store")]
        for i, a in enumerate(who):                # in any log: this account ever seen with this machine or address
            for b in who[i + 1:]:
                pair = tuple(sorted((a, b)))
                out.append((("any log", pair[0][0], pair[1][0]), ("any", *pair)))
        return out

    @staticmethod
    def sizes(x):
        for p, n in x["numbers"]:
            yield (x["what"], p), n
            for w in x["who"]:
                yield (x["what"], p, w), n

    def counts(self, rows):
        """Yields (row, [(key, count)]): how often this happened, and to how many targets, in the last ticks."""
        recent = defaultdict(list)
        for x in rows:
            out = []
            for w in x["who"]:
                key = ("often", x["what"], w)
                recent[key] = [r for r in recent[key] if r[0] > x["tick"] - WINDOW] + [(x["tick"], None)]
                out.append((key, len(recent[key])))
                for o in x["who"]:
                    if o[0] != w[0] or o == w:
                        continue
                    key = ("many", x["what"], w)
                    recent[key] = [r for r in recent[key] if r[0] > x["tick"] - WINDOW] + [(x["tick"], o)]
                    out.append((key, len({r[1] for r in recent[key]})))
            for p, n in x["numbers"]:              # how much in all: a slow copy in small parts adds up
                for w in x["who"]:
                    key = ("in all", (x["what"], p), w)
                    recent[key] = [r for r in recent[key] if r[0] > x["tick"] - WINDOW] + [(x["tick"], n)]
                    out.append((key, sum(r[1] for r in recent[key])))
            yield x, out

    # ---------- learning ----------
    def _learn(self, days):
        seen_on = defaultdict(set)                 # fact -> days
        for d, day in enumerate(days):
            for x in day:
                for _, fact in self.facts(x):
                    seen_on[fact].add(d)
        self.seen = set(seen_on)
        news = defaultdict(set)
        for d, day in enumerate(days):             # what would have been new on this day, knowing only the others
            for x in day:
                for kind, fact in self.facts(x):
                    if seen_on[fact] == {d}:
                        news[kind].add(fact)
        n = max(1, self.days)
        self.per_day = {k: len(v) / n for k, v in news.items()}
        self.most, self.top = defaultdict(float), defaultdict(int)
        for day in days:
            for x, counted in self.counts(day):
                for key, v in self.sizes(x):
                    self.most[key] = max(self.most[key], v)
                for key, v in counted:
                    self.top[key] = max(self.top[key], v)
                    self.top[key[:2]] = max(self.top[key[:2]], v)
        # How many others each one deals with on an ordinary day, next to the typical one of its kind. A public server meets
        # hundreds of strangers, so two of them having visited it says nothing about the two.
        meets = defaultdict(set)
        for d, day in enumerate(days):
            for x in day:
                for w in x["who"]:
                    meets[w].update((d, o) for o in x["who"] if o != w)
        # An outside address that three employees or more use on most ordinary days is the office's own, or a service everyone uses
        self.shared = {w[1] for w, m in meets.items() if w[0] == "address"
                       and 2 * sum(c >= 3 for c in Counter(d for d, o in m if o[0] == "account").values()) > n}
        typical = {k: sorted(len(m) for w, m in meets.items() if w[0] == k) for k in {w[0] for w in meets}}
        self.busy = {w: len(m) / max(6 * n, typical[w[0]][len(typical[w[0]]) // 2]) for w, m in meets.items()}
        scores = []                                # how surprising ordinary days are, each judged by the others
        for d, day in enumerate(days):
            told = set()
            for x in day:
                new = [(k, f) for k, f in self.facts(x) if seen_on[f] == {d} and f not in told]
                told.update(f for _, f in new)
                x["score"] = self._score([self._weight(k) for k, _ in new])
                scores.append(x["score"])
        self.ordinary = sorted(scores, reverse=True)
        self.usual_heat = defaultdict(float)       # and how much of it there is around each one on an ordinary day
        for day in days:
            last = max((x["tick"] for x in day), default=0)
            for t in range(30, last + 1, 15):
                for w, h in self._sum(day, t, 60).items():
                    self.usual_heat[w] = max(self.usual_heat[w], h)

    def _weight(self, kind):
        """0 when new ones appear three times a day or more, about 3 when almost never."""
        rate = self.per_day.get(kind, 0) + 0.5 / max(1, self.days)
        return max(0.0, math.log(3 / rate))

    @staticmethod
    def _score(weights):
        w = sorted(weights, reverse=True)
        return (w[0] + 0.25 * sum(w[1:4])) if w else 0.0

    def usual_per_day(self, score):
        """How many events on an ordinary day are at least this surprising."""
        return sum(s >= score for s in self.ordinary) / max(1, self.days)

    # ---------- a live event ----------
    def judge(self, x, counted, told):
        """Adds "score" and "new" (in words) to the event. A fact is news only the first time."""
        found, x["news"] = [], []
        for kind, fact in self.facts(x):
            if fact not in self.seen and fact not in told:
                told.add(fact)
                w = self._weight(kind)
                if w > 0:
                    found.append((w, self._words(kind, fact)))
                    x["news"].append((kind, w))
        for key, v in self.sizes(x):
            usual = self.most.get(key)
            # the size is compared with this target's own record, and counts for more when it beats everyone's
            if usual and v > 2 * usual and v > 2 * told_max(told, key):
                told.add((key, v))
                x["news"].append((key[:2], 2.5 if v > self.most[key[:2]] else 1.2))
                found.append((2.5 if v > self.most[key[:2]] else 1.2, f"{key[1]} is {v / usual:.0f} times the most ever recorded" + (f" for {key[2][1]}" if len(key) > 2 else "")))
        for key, v in counted:
            usual = max(self.top.get(key, 0), 2)
            if key[0] == "in all":
                if len(told_steps := [t for t in (2, 5, 20) if v > t * usual and (key, t) not in told]) and self.top.get(key[:2], 0) < 3 * v:
                    told.update((key, t) for t in told_steps)
                    w = 1.2 + 0.4 * len([t for t in (5, 20) if v > t * usual]) + 0.6 * (v > self.top.get(key[:2], 0))
                    x["news"].append((key[:2], w))
                    found.append((w, f"{key[1][1].split('.')[-1]} by {key[2][1]} adds up to {v:.3g} within {WINDOW} ticks, {v / usual:.0f} times the most ever recorded for it"))
                continue
            if v >= 2 * usual and v > self.top.get(key[:2], 0) * (1.0 if key in self.top else 0.7) and (key, v // usual) not in told:
                told.add((key, v // usual))
                x["news"].append((key[:2], 2.0))
                found.append((2.0, f"{v} {'times' if key[0] == 'often' else 'different targets'} within {WINDOW} ticks by {key[2][1]}, the most ever recorded was {self.top.get(key, 0)}"))
        found.sort(key=lambda f: -f[0])
        x["score"], x["new"] = self._score([w for w, _ in found]), list(dict.fromkeys(t for _, t in found))[:3]
        return x

    def get_used_to(self, rows):
        """Events we are told are ordinary, from this very day: they are known from now on, and never news."""
        for x, counted in self.counts(rows):
            self.seen.update(f for _, f in self.facts(x))
            for key, v in self.sizes(x):
                self.most[key] = max(self.most[key], v)
            for key, v in counted:
                self.top[key] = max(self.top.get(key, 0), v)
                self.top[key[:2]] = max(self.top.get(key[:2], 0), v)

    def heat(self, rows, now, memory=60):
        """How much unusual there is around every machine, account and address: each sort of news counts once,
        with the strongest of its kind. Less what was around the same one on the recorded days."""
        return {w: h - OWN * self.usual_heat.get(w, 0) for w, h in self._sum(rows, now, memory).items()}

    @staticmethod
    def _sum(rows, now, memory):
        sorts = defaultdict(lambda: defaultdict(list))
        for x in rows:
            if x["score"] > 0.3 and now - memory < x["tick"] <= now:
                for w in x["who"]:
                    sorts[w][x["what"]].append(x["score"])
        return {w: sum(max(v) + REPEAT * sum(sorted(v)[:-1][-4:]) for v in s.values()) for w, s in sorts.items()}

    def _words(self, kind, fact):
        rate = self.per_day.get(kind, 0)
        often = "never on the recorded days" if rate == 0 else f"new ones: {rate:.1g} a day"
        if fact[0] == "any":
            return f"{fact[1][1]} with {fact[2][1]} for the first time ({often})"
        if len(fact) == 1:
            return f"first {fact[0]} ever ({often})"
        pairs = " + ".join(f"{fact[i]}={str(fact[i + 1])[:50]}" for i in range(1, len(fact), 2))
        return f"first {pairs} ({often})"


def told_max(told, key):
    return max((t[1] for t in told if len(t) == 2 and t[0] == key), default=0)


def short(x):
    """One event as one line for Haiku, with inside addresses already turned into names."""
    parts = [f"{p.split('.')[-1]}={v}" for p, _, v in x["fields"]] + [f"{p.split('.')[-1]}={n:g}" for p, n in x["numbers"]]
    pid = [v for p, v in flatten(x["raw"]) if p.split(".")[-1].lower() == "pid"]
    extra = "".join(f" {k}={v}" for k, v in x["who"] if k not in ("machine", "account", "address", "domain", "store"))
    return f"t{x['tick']} {str(x['what']).split('/')[0]} " + " ".join(parts)[:330] + (f" pid={pid[0]}" if pid else "") + extra
