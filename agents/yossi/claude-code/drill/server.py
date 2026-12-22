"""A dress rehearsal: an invented organiser, with a brief, an API and scoring we did not design the agent for.

    python3 agents/yossi/claude-code/drill/server.py --ordinary     # an ordinary day, to record
    python3 agents/yossi/claude-code/drill/server.py --seed 7       # a round with an attacker

Give BRIEF.md to your coding agent as if it came from the organisers. Try not to read this file first.
Everything runs on this computer only. Every start is a new round of the same organisation (--seed).
"""
import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(HERE), str(HERE.parents[2])]

from offices import OFFICES

TOKEN = "drill-token"
PAGE = 50
TABLES = {"auth": "logins", "conn": "traffic", "proc": "programs", "transfer": "uploads", "group_change": "roles"}
VERBS = {"lock-user": ("disable_account", "user"), "unplug": ("isolate_host", "machine"), "drop-ip": ("block_ip", "ip")}
WRONG = {"disable_account": 20, "isolate_host": 12, "block_ip": 4}
STAGE_POINTS = [50, 45, 35, 25, 10]


def side(value):
    value = str(value)
    return {"machine": value[5:]} if value.startswith("host:") else {"ip": value}


def row(e, tick_seconds):
    out = {"at": round(e["tick"] * tick_seconds, 2)}
    if e["kind"] == "auth":
        return {**out, "user": e["user"], "on": e["host"], "from": side(e["src_ip"]), "outcome": "granted" if e["success"] else "denied"}
    if e["kind"] == "conn":
        return {**out, "from": side(e["src_ip"]), "to": {"machine": e["dst_host"], "port": e["port"]}}
    if e["kind"] == "proc":
        return {**out, "machine": e["host"], "user": e["user"], "image": e["name"]}
    if e["kind"] == "transfer":
        return {**out, "machine": e["host"], "to": {"ip": e["dst_ip"]}, "kilobytes": e["bytes"] // 1000}
    return {**out, "user": e["user"], "role": e["group"], "on": e["host"]}


class Round:
    def __init__(self, game, tick_seconds, max_ticks):
        self.game, self.tick_seconds, self.max_ticks = game, tick_seconds, max_ticks
        self.tables, self.lock = {t: [] for t in TABLES.values()}, threading.Lock()
        self.wrong = []
        original = game._apply

        def apply(action, target):
            before = game.false_positives
            original(action, target)
            if game.false_positives > before:
                self.wrong.append(action)
        game._apply = apply

    def over(self):
        return self.game.stopped or self.game.won or self.game.tick >= self.max_ticks

    def run(self):
        while not self.over():
            time.sleep(self.tick_seconds)
            with self.lock:
                before = len(self.game.events)
                self.game.step_once()
                for e in self.game.events[before:]:
                    self.tables[TABLES[e["kind"]]].append(row(e, self.tick_seconds))

    def report(self):
        g = self.game
        if not self.over():
            return {"phase": "on", "clock": round(g.tick * self.tick_seconds, 2)}
        end = max(60, g.tick)
        minutes = sum(end - since for since in g.innocent_down.values())
        points = (STAGE_POINTS[g.stage_index] if g.stopped else 0) - sum(WRONG[a] for a in self.wrong) - 0.5 * minutes
        return {"phase": "over", "clock": round(g.tick * self.tick_seconds, 2), "contained": g.stopped,
                "mistakes": len(self.wrong), "score": round(points, 1)}


def handler(rnd):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def allowed(self):
            if self.headers.get("Authorization") == f"Bearer {TOKEN}":
                return True
            self.reply(401, {"problem": "missing or wrong token"})
            return False

        def do_GET(self):
            if not self.allowed():
                return
            url = urlparse(self.path)
            with rnd.lock:
                if url.path == "/round":
                    self.reply(200, rnd.report())
                elif url.path.startswith("/logs/") and url.path[6:] in rnd.tables:
                    skip = int(parse_qs(url.query).get("skip", ["0"])[0])
                    rows = rnd.tables[url.path[6:]]
                    self.reply(200, {"rows": rows[skip:skip + PAGE], "total": len(rows)})
                else:
                    self.reply(404, {"problem": "no such page"})

        def do_POST(self):
            if not self.allowed():
                return
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            verb = VERBS.get(body.get("verb"))
            if self.path != "/respond" or not verb or not body.get(verb[1]):
                self.reply(422, {"problem": "need a known verb and its target field"})
                return
            with rnd.lock:
                rnd.game.take_action(verb[0], str(body[verb[1]]))
            self.reply(202, {"status": "queued"})
    return Handler


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--ordinary", action="store_true")
    p.add_argument("--port", type=int, default=8777)
    p.add_argument("--tick-seconds", type=float, default=1.0)
    args = p.parse_args()
    game = list(OFFICES.values())[args.seed % 4](seed=args.seed, delay=1, quiet=args.ordinary)
    rnd = Round(game, args.tick_seconds, 150 if args.ordinary else 100)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler(rnd))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"Round open at http://127.0.0.1:{args.port}  token: {TOKEN}", flush=True)
    try:
        rnd.run()
        print("Round over:", rnd.report(), flush=True)
        time.sleep(5)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
