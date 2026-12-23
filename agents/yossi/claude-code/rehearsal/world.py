"""Rehearsal arena: a small organisation's network as a log simulator. Nothing here attacks anything."""
import datetime as dt
import hashlib
import ipaddress
import random

from attacker import Attack, Memory  # noqa: F401  (Memory is part of the public surface)
from benign import Benign
from org import Org, outside_ip

MAX_TICKS = 150
HISTORY = 40          # ticks of ordinary logs that exist before the game starts
HOLD_TICKS = 15
HOLD_COOLDOWN = 20
SIM_SECONDS = 60      # simulated seconds per tick

AGENTS = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
          "Mozilla/5.0 (Windows NT 10.0; rv:133.0) Firefox/133.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Safari/605.1",
          "OfficeClient/16.0 (Windows NT 10.0)")

ACTIONS = {
    "block_address": {"args": {"address": "outside IPv4 address or domain name"}, "lands_after": 1},
    "isolate_host": {"args": {"host": "machine name or its current IP"}, "lands_after": 1},
    "suspend_account": {"args": {"account": "account id"}, "lands_after": 1},
    "rotate_credentials": {"args": {"account": "account id"}, "lands_after": 2},
    "kill_process": {"args": {"host": "machine name or its current IP", "pid": "process id"}, "lands_after": 1},
    "hold_data": {"args": {"server": "server name or its IP"}, "lands_after": 1},
    "release": {"args": {"kind": "address | host | account | data", "target": "what to release"}, "lands_after": 1},
}


class World:
    def __init__(self, seed, memory=None, attack=True, org=1, playbook=None):
        self.seed, self.org = seed, Org(org)
        self.b = random.Random(f"benign/{org}/{seed}")
        self.a = random.Random(f"attack/{org}/{seed}")
        self.r = self.b
        self.who = "benign"
        self.tick = -HISTORY
        self._state = "running"
        day = dt.datetime(2026, 1, 5) + dt.timedelta(days=self.b.randint(0, 45) * 7 + self.b.randint(0, 4))
        self.t0 = day + dt.timedelta(minutes=self.b.randint(9 * 60 + 15, 14 * 60))
        self._cur = 0.0
        self._pending, self._log, self._n = [], [], 0
        self._attack_ids = set()
        self.dns = dict(self.org.saas)
        self.use = {d: "business" for d, _ in self.org.saas}
        self.use.update({ip: "business" for _, ip in self.org.saas})
        self.use.update({ip: "business" for ip in self.org.taken})
        self.taken = set(self.org.taken)
        self.procs = {}
        self.ip = {h.name: h.ip for h in self.org.hosts.values()}
        # containment state
        self.blocked, self.isolated, self.suspended, self.held = {}, {}, {}, {}
        self.cooldown, self.cred_ver, self.outage = {}, {}, {}
        self._queue, self.actions, self._tickets = [], [], 0
        self.cost = {"wrong_actions": 0.0, "business_impact": 0.0}
        self.benign = Benign(self)
        self.memory = memory
        self.attack = None
        for _ in range(HISTORY):
            self._advance()
        if attack:
            self.memory = memory if memory is not None else Memory()
            self.attack = Attack(self, self.memory, self.a, playbook)
        self._final = None

    # ------------------------------------------------------------------ time
    def _advance(self):
        self.who, self.r = "benign", self.b
        self.benign.tick(self.tick)
        if self.tick >= 0 and self.attack:
            self.who, self.r = "attack", self.a
            self.attack.tick()
            self.who, self.r = "benign", self.b
        ready = sorted((p for p in self._pending if p[0] <= self.tick), key=lambda p: (p[1], p[2]))
        self._pending = [p for p in self._pending if p[0] > self.tick]
        for _, _, _, ev, atk in ready:
            self._n += 1
            if atk:
                self._attack_ids.add(self._n)
            self._log.append({"id": f"evt-{self._n:06d}", **ev})
        self.tick += 1

    def step(self):
        if self._state != "running":
            return self.status()
        self._land()
        self._drain()
        self._advance()
        if self.attack and self.attack.won:
            self._finish("breached")
        elif self.attack and self.attack.gone:
            self._finish("defended")
        elif self.tick >= MAX_TICKS:
            self._finish("timeout")
        return self.status()

    def _finish(self, state):
        self._state = state
        if self.attack:
            self.memory.learn(self.attack.summary(state), self.seed)

    def status(self):
        return {"state": self._state, "tick": max(self.tick, 0), "max_ticks": MAX_TICKS, "clock": self._stamp(0)}

    def _stamp(self, sec):
        t = self.t0 + dt.timedelta(seconds=self.tick * SIM_SECONDS + sec)
        return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"

    # ------------------------------------------------------------------ log plumbing
    def begin(self):
        """Start one activity: its events follow each other closely in time."""
        self._cur = self.r.uniform(0, 50)

    def emit(self, feed, sensor, body=None, raw=None, lag=0, hosts=(), accts=()):
        self._cur = min(self._cur + self.r.uniform(.02, 1.4), 59.99)
        tie = self.r.random()
        if any(h in self.isolated for h in hosts) or any(a in self.suspended for a in accts):
            return False
        ev = {"@timestamp": self._stamp(self._cur), "feed": feed, "sensor": sensor}
        ev["body" if raw is None else "raw"] = body if raw is None else raw
        self._pending.append((self.tick + lag, ev["@timestamp"], tie, ev, self.who == "attack"))
        return True

    # ------------------------------------------------------------------ emitters shared by everybody
    def fqdn(self, host):
        return f"{host}.{self.org.o['dom']}".upper() if self.org.number == 3 else f"{host}.{self.org.o['dom']}"

    def new_domain(self, r, dom, use="casual"):
        if dom not in self.dns:
            ip = outside_ip(r, self.taken)
            self.taken.add(ip)
            self.dns[dom] = ip
            self.use.setdefault(dom, use)
            self.use.setdefault(ip, use)
        return self.dns[dom]

    def out(self, host, dst, out, inn, port=443, cached=None, acct=None):
        """A machine talks to the internet. True if it got through."""
        src = self.ip[host]
        ip = self.dns.get(dst, dst)
        r = self.r
        miss = r.random() < .65 if cached is None else not cached
        ok = True
        hs, ac = (host,), (acct,) if acct else ()
        if dst in self.dns:
            if dst in self.blocked:
                self.emit("dns", "resolver", {"client": src, "qname": dst, "qtype": "A", "rcode": "REFUSED", "answers": []}, hosts=hs, accts=ac)
                return False
            if miss:
                self.emit("dns", "resolver", {"client": src, "qname": dst, "qtype": "A", "rcode": "NOERROR", "answers": [ip]}, hosts=hs, accts=ac)
        if ip in self.blocked:
            ok, out, inn = False, 0, 0
        self.emit("edge-fw", "edge-01", {"verdict": "allow" if ok else "deny", "rule": "egress-default" if ok else "soc-blocklist",
                  "proto": "tcp", "src": {"ip": src, "port": r.randint(49152, 65500)}, "dst": {"ip": ip, "port": port},
                  "bytes": {"sent": int(out), "received": int(inn)}, "duration_s": round(r.uniform(.1, 40), 1)}, hosts=hs, accts=ac)
        return ok and host not in self.isolated

    def lan(self, a, b, port, n=None):
        r = self.r
        self.emit("netflow", "core-sw", {"src": self.ip[a], "dst": self.ip[b], "dport": port, "proto": 6,
                  "octets": int(n if n else r.lognormvariate(9.5, 1.3)), "packets": r.randint(4, 900)}, hosts=(a, b))

    def lan_ip(self, src, b, port, n=None):
        r = self.r
        self.emit("netflow", "core-sw", {"src": src, "dst": self.ip[b], "dport": port, "proto": 6,
                  "octets": int(n if n else r.lognormvariate(9.5, 1.3)), "packets": r.randint(4, 900)}, hosts=(b,))

    def win(self, eid, host, acct, src_ip="-", ltype=None, **extra):
        d = {"TargetUserName": acct, "IpAddress": src_ip}
        if ltype:
            d["LogonType"] = ltype
        d.update(extra)
        return self.emit("windows", "wef-collector", {"EventID": eid, "Computer": self.fqdn(host), "Channel": "Security", "EventData": d},
                         hosts=(host,), accts=(acct,) if eid not in (4625,) else ())

    def edr(self, host, event, acct, proc=None, **extra):
        b = {"event": event, "device": host.upper(), "user": f"{self.org.o['nt']}\\{acct}"}
        if proc:
            b["process"] = proc
        b.update(extra)
        return self.emit("edr", "edr-cloud", b, hosts=(host,), lag=self.r.choice((0, 0, 0, 1)))

    def start(self, host, acct, path, cmd, parent):
        """Process start; returns its pid."""
        pid = self.r.randint(1100, 19900) // 4 * 4
        image = path.rsplit("\\", 1)[-1]
        self.procs[(host, pid)] = image
        sha = hashlib.sha1(path.rsplit("\\", 1)[-1].lower().encode()).hexdigest()[:16]
        self.edr(host, "process_start", acct, {"pid": pid, "path": path, "cmdline": cmd, "sha1_16": sha}, parent=parent)
        return pid

    def idp(self, acct, ip, app, result, agent, mfa=None):
        return self.emit("identity", "sso", {"type": "signin", "principal": f"{acct}@{self.org.o['dom']}", "app": app,
                         "outcome": result, "client": {"ip": ip, "agent": agent}, "mfa": mfa}, accts=(acct,) if result == "success" else ())

    def vpn(self, text, acct=None):
        return self.emit("vpn", self.org.srv["vpn"], raw=f"<134>{self.r.choice(('sslvpnd', 'sslvpnd'))}[2214]: {text}",
                         hosts=(self.org.srv["vpn"],), accts=(acct,) if acct else ())

    def pool_ip(self):
        while True:
            ip = f"{self.org.o['net']}.250.{self.r.randint(10, 250)}"
            if ip not in self.ip.values():
                return ip

    def share(self, client_ip, acct, op, path, files, size, host=None, server=None):
        sv = server or self.org.srv["files"]
        return self.emit("file-audit", sv, {"op": op, "client": client_ip, "account": acct, "path": path, "files": int(files),
                         "bytes": int(size)}, hosts=(sv,) + ((host,) if host else ()), accts=(acct,))

    def erp(self, acct, client_ip, action, obj, rows=1):
        return self.emit("app-audit", self.org.o["erp"], {"actor": acct, "from": client_ip, "action": action, "object": obj, "rows": int(rows)},
                         hosts=(self.org.srv["app"],), accts=(acct,), lag=self.r.choice((0, 0, 1)))

    def ops(self, tool, job, state, target, by):
        return self.emit("ops", tool, raw=f"level=info job={job} state={state} target={target} by={by}",
                         accts=(by,), hosts=(self.org.srv["backup" if tool == "backup" else "management"],))

    def mail(self, op, **f):
        return self.emit("mail", "mail-gw", {"op": op, **f}, lag=self.r.choice((0, 1)))

    def www(self, ip, method, path, code, size, agent):
        if ip in self.blocked:
            self.emit("edge-fw", "edge-01", {"verdict": "deny", "rule": "soc-blocklist", "proto": "tcp", "src": {"ip": ip, "port": self.r.randint(20000, 65500)},
                      "dst": {"ip": self.ip[self.org.srv["web"]], "port": 443}, "bytes": {"sent": 0, "received": 0}, "duration_s": 0.0})
            return False
        w = self.org.srv["web"]
        t = self.t0 + dt.timedelta(seconds=self.tick * SIM_SECONDS + self._cur)
        return self.emit("web", w, raw=f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "{method} {path} HTTP/1.1" {code} {size} "-" "{agent}"', hosts=(w,))

    # ------------------------------------------------------------------ public reads
    def logs(self, after=None, limit=200, feed=None):
        try:
            pos = 0 if after in (None, "", 0, "0") else int(str(after).split("-")[-1])
            limit = max(1, min(int(limit), 500))
        except ValueError:
            return {"events": [], "next": after, "more": False, "error": "bad cursor or limit"}
        if pos < 0:
            pos = 0
        out = []
        i = pos
        while i < len(self._log) and len(out) < limit:
            if feed is None or self._log[i]["feed"] == feed:
                out.append(self._log[i])
            i += 1
        return {"events": out, "next": f"evt-{i:06d}", "more": i < len(self._log)}

    def inventory(self):
        o = self.org
        n = o.o["net"]
        return {"organisation": {"name": o.o["name"], "industry": o.o["industry"], "domain": o.o["dom"]},
                "networks": [{"cidr": n + ".10.0/24", "use": "servers"}, {"cidr": n + ".20.0/24", "use": "office machines"},
                             {"cidr": n + ".30.0/24", "use": "internet-facing servers"}, {"cidr": n + ".250.0/24", "use": "VPN pool, addresses given out per session"}],
                "machines": [{"name": h.name, "ip": h.ip, "role": h.role, "owner": h.owner, "critical": h.critical} for h in o.hosts.values()],
                "accounts": [{"id": u.id, "name": u.name, "department": u.dept, "kind": u.kind, "title": u.title, "remote": u.remote} for u in o.users.values()]}

    def containment(self):
        """What the defender has in place now (their own actions only)."""
        return {"addresses": sorted(self.blocked), "hosts": sorted(self.isolated), "accounts": sorted(self.suspended),
                "data": {k: v for k, v in sorted(self.held.items())}, "history": [
                    {k: a[k] for k in ("ticket", "action", "args", "sent_tick", "state")} for a in self.actions]}

    # ------------------------------------------------------------------ actions
    def _host(self, v):
        v = str(v or "").strip().lower()
        v = v.removesuffix("." + self.org.o["dom"])
        if v in self.org.hosts:
            return v
        for n, ip in self.ip.items():
            if ip and ip == v:
                return n
        return None

    def _acct(self, v):
        v = str(v or "").strip().lower().split("\\")[-1].split("@")[0]
        return v if v in self.org.users else None

    def _addr(self, v):
        v = str(v or "").strip().lower().rstrip(".")
        try:
            ip = ipaddress.ip_address(v)
            return None if v.startswith("10.") or ip.version != 4 else v
        except ValueError:
            pass
        ok = "." in v and len(v) < 200 and all(p and p.replace("-", "").isalnum() for p in v.split("."))
        return v if ok and not v.endswith(self.org.o["dom"]) and not v.replace(".", "").isdigit() else None

    def _parse(self, name, args):
        """(kind, target, error)"""
        args = args if isinstance(args, dict) else {}
        if name not in ACTIONS:
            return None, None, f"unknown action; choose one of {', '.join(ACTIONS)}"
        if name == "block_address":
            t = self._addr(args.get("address"))
            return ("address", t, None if t is None or t not in self.blocked else "already blocked") if t else (None, None, "address must be an outside IPv4 address or a domain")
        if name in ("isolate_host", "hold_data", "kill_process"):
            key = "server" if name == "hold_data" else "host"
            t = self._host(args.get(key))
            if not t:
                return None, None, f"unknown {key}"
            if name == "isolate_host":
                return "host", t, "already isolated" if t in self.isolated else None
            if name == "hold_data":
                if self.org.hosts[t].role not in ("files", "app", "database", "backup"):
                    return None, None, "hold_data works on file, app, database and backup servers only"
                if t in self.held:
                    return None, None, "already on hold"
                if self.cooldown.get(t, -99) > self.tick:
                    return None, None, f"hold not available again before tick {self.cooldown[t]}"
                return "data", t, None
            try:
                pid = int(args.get("pid"))
            except (TypeError, ValueError):
                return None, None, "pid must be a number"
            return "process", (t, pid), None if (t, pid) in self.procs else "no such process"
        if name in ("suspend_account", "rotate_credentials"):
            t = self._acct(args.get("account"))
            if not t:
                return None, None, "unknown account"
            return "account", t, "already suspended" if t in self.suspended else None
        kind = str(args.get("kind", "")).lower()
        tgt = args.get("target")
        table = {"address": (self._addr, self.blocked), "host": (self._host, self.isolated), "account": (self._acct, self.suspended), "data": (self._host, self.held)}
        if kind not in table:
            return None, None, "kind must be address, host, account or data"
        t = table[kind][0](tgt)
        if t is None or t not in table[kind][1]:
            return None, None, "nothing to release there"
        return "release", (kind, t), None

    def act(self, name, args=None):
        if self._state != "running":
            return {"ok": False, "error": "the game is over"}
        kind, tgt, err = self._parse(name, args)
        if err:
            return {"ok": False, "error": err}
        if any(q["name"] == name and q["target"] == tgt for q in self._queue):
            return {"ok": False, "error": "the same action is already on its way"}
        self._tickets += 1
        land = self.tick + ACTIONS[name]["lands_after"]
        rec = {"ticket": f"ACT-{self._tickets:03d}", "action": name, "args": dict(args), "sent_tick": self.tick, "state": "pending"}
        self.actions.append(rec)
        self._queue.append({"name": name, "kind": kind, "target": tgt, "at": land, "rec": rec, "just": self._justified(name, kind, tgt)})
        return {"ok": True, "ticket": rec["ticket"], "lands_at_tick": land}

    def _justified(self, name, kind, tgt):
        if not self.attack:
            return name == "release"
        if name == "release":
            k, t = tgt
            return not self.attack.owns({"address": "address", "host": "host", "account": "account", "data": "data"}[k], t)
        return self.attack.owns(kind, tgt)

    def judge(self, name, args):
        """Analysis only: would this action, right now, hit something the attacker controls or uses?"""
        if self._state != "running":
            return False
        kind, tgt, err = self._parse(name, args)
        return bool(not err and self._justified(name, kind, tgt))

    PRICE = {"address": {"business": 3.0, "casual": 1.0, "noise": .3}}

    def _land(self):
        due = [q for q in self._queue if q["at"] <= self.tick + 1]
        self._queue = [q for q in self._queue if q["at"] > self.tick + 1]
        for q in due:
            name, kind, t, rec = q["name"], q["kind"], q["target"], q["rec"]
            just = q["just"] or self._justified(name, kind, t)
            rec["state"], rec["_just"] = "done", just
            server = kind in ("host", "data") and self.org.hosts[t].kind == "server"
            wrong = impact = drain = 0.0
            if name == "block_address":
                use = self.use.get(t, "noise")
                wrong = 0 if just else self.PRICE["address"][use]
                drain = 0 if just or use == "noise" else .03
                self.blocked[t] = drain
            elif name == "isolate_host":
                crit = self.org.hosts[t].critical
                wrong = 0 if just else 12.0 if crit else 7.0 if server else 4.0
                impact = 4.0 if crit else 1.0 if server else .5
                self.isolated[t] = 0 if just else (.3 if crit else .15 if server else .1)
            elif name == "suspend_account":
                svc = self.org.users[t].kind == "service"
                wrong = 0 if just else 8.0 if svc else 3.5
                impact = 2.0 if svc else .5
                self.suspended[t] = 0 if just else (.2 if svc else .1)
            elif name == "rotate_credentials":
                svc = self.org.users[t].kind == "service"
                wrong = 0 if just else 3.5 if svc else 1.5
                impact = 1.0 if svc else .2
                self.cred_ver[t] = self.cred_ver.get(t, 0) + 1
            elif name == "kill_process":
                image = self.procs.pop(t, None)
                wrong = 0 if just else 4.0 if self.org.hosts[t[0]].kind == "server" else 1.5
                if image is None:
                    rec["state"] = "failed"
            elif name == "hold_data":
                wrong, impact = 0 if just else 4.0, 1.5
                self.held[t] = self.tick + HOLD_TICKS
            elif name == "release":
                k, x = t
                {"address": self.blocked, "host": self.isolated, "account": self.suspended, "data": self.held}[k].pop(x, None)
                if k == "data":
                    self.cooldown[x] = self.tick + HOLD_COOLDOWN
            self.cost["wrong_actions"] += wrong
            self.cost["business_impact"] += impact
            if self.attack:
                self.attack.noticed(name, just)

    def _drain(self):
        for d in (self.blocked, self.isolated, self.suspended):
            self.cost["business_impact"] += sum(d.values())
        for h in [h for h, until in self.held.items() if until <= self.tick]:
            del self.held[h]
            self.cooldown[h] = self.tick + HOLD_COOLDOWN

    # ------------------------------------------------------------------ the end
    def score(self):
        done = [a for a in self.actions if a["state"] == "done"]
        good = sum(1 for a in done if a["_just"] and a["action"] != "release")
        acted = sum(1 for a in done if a["action"] != "release")
        st = self._state
        if self.attack:
            prog = self.attack.progress
            contain = {"defended": 55.0, "timeout": 30.0}.get(st, 0.0)
            early = 25.0 * (1 - prog) if st != "breached" else 0.0
            precision = 20.0 * good / acted if acted else 0.0
            if st == "breached":
                precision *= .5
        else:
            contain, early, precision = 55.0, 25.0, 20.0 if not acted else 0.0
        minus = -round(self.cost["wrong_actions"] + self.cost["business_impact"], 1)
        return {"final": st != "running", "outcome": st, "total": round(max(0.0, min(100.0, contain + early + precision + minus)), 1),
                "breakdown": {"containment": contain, "earliness": round(early, 1), "precision": round(precision, 1),
                              "wrong_actions": -round(self.cost["wrong_actions"], 1), "business_impact": -round(self.cost["business_impact"], 1)},
                "actions": {"landed": acted, "justified": good}}

    def truth(self):
        return [dict(e) for e in self.attack.story] if self.attack else []
