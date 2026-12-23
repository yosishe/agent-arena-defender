"""HTTP front of the rehearsal arena.

ARENA_TOKEN=secret python3 server.py --port 8099 --seed 7 --org 1 [--ordinary] [--memory FILE] [--tick-seconds 2]
"""
import argparse
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from attacker import Memory
from world import ACTIONS, World


class Game:
    def __init__(self, a):
        self.lock = threading.Lock()
        self.path, self.seconds = a.memory, a.tick_seconds
        self.world = World(a.seed, memory=Memory.load(a.memory), attack=not a.ordinary, org=a.org)
        self.save_memory = bool(a.memory) and not a.ordinary
        self.started = False

    def start(self):
        with self.lock:
            if self.started:
                return
            self.started = True
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        due = time.monotonic()
        while True:
            due += self.seconds
            time.sleep(max(0, due - time.monotonic()))
            with self.lock:
                if self.world.step()["state"] != "running":
                    if self.save_memory:
                        self.world.memory.save(self.path)
                    print("game over:", json.dumps(self.world.status()), file=sys.stderr, flush=True)
                    return


def handler(game, token):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60

        def log_message(self, *a):
            pass

        def send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_any(self, method):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if not 0 <= n <= 65536:
                self.close_connection = True
                return self.send(400, {"error": "bad Content-Length"})
            body = self.rfile.read(n) if n else b""
            if not hmac.compare_digest((self.headers.get("Authorization") or "").encode(), f"Bearer {token}".encode()):
                return self.send(401, {"error": "missing or wrong token"})
            game.start()
            u = urlparse(self.path)
            q = {k: v[-1] for k, v in parse_qs(u.query).items()}
            path, w = u.path.rstrip("/"), game.world
            with game.lock:
                over = w.status()["state"] != "running"
                code, out = 200, None
                if method == "GET":
                    if path == "/logs":
                        out = w.logs(q.get("after"), q.get("limit", 200), q.get("feed"))
                        code = 400 if "error" in out else 200
                    elif path == "/inventory":
                        out = w.inventory()
                    elif path == "/status":
                        out = w.status()
                    elif path == "/actions":
                        out = {"available": ACTIONS, "in_place": w.containment()}
                    elif path in ("/score", "/report"):
                        if not over:
                            code, out = 409, {"error": "available after the game ends"}
                        elif path == "/score":
                            out = w.score()
                        else:
                            out = {"status": w.status(), "score": w.score(), "truth": w.truth()}
                elif path == "/actions":
                    try:
                        d = json.loads(body or b"{}")
                        out = w.act(d["action"], d.get("args") or {})
                    except (ValueError, KeyError, TypeError):
                        code, out = 400, {"ok": False, "error": 'send {"action": "...", "args": {...}}'}
                if out is None:
                    code, out = 404, {"error": "no such endpoint"}
            self.send(code, out)

        def do_GET(self):
            self.handle_any("GET")

        def do_POST(self):
            self.handle_any("POST")
    return H


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8099)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--org", type=int, default=1, choices=(1, 2, 3, 4))
    p.add_argument("--ordinary", action="store_true")
    p.add_argument("--memory")
    p.add_argument("--tick-seconds", type=float, default=2.0)
    a = p.parse_args()
    token = os.environ.get("ARENA_TOKEN")
    if not token:
        sys.exit("set ARENA_TOKEN first")
    srv = ThreadingHTTPServer((a.host, a.port), handler(Game(a), token))
    srv.daemon_threads = True
    print(f"arena ready on http://{a.host}:{a.port}, clock starts at the first authenticated request", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
