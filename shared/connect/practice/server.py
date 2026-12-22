"""An invented arena API, served locally, for practising the connection step.

    python3 -m shared.connect.practice.server --attacker slow --busy

It wraps our practice simulation behind different names and shapes (see API.md),
and runs it in real time on 127.0.0.1 only. Nothing here comes from the organizers.
"""
import argparse
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from shared.arena.sim import ATTACKERS, Simulation

TOKEN = "practice-token"
OPS = {"DENY_ADDR": "block_ip", "QUARANTINE_NODE": "isolate_host",
       "SUSPEND_ACCOUNT": "disable_account", "TERMINATE_IMAGE": "kill_process"}
START = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def _iso(tick, tick_seconds):
    return (START + timedelta(seconds=tick * tick_seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _endpoint(src):
    src = str(src)
    return {"node": src[5:]} if src.startswith("host:") else {"addr": src}


def to_record(seq, e, tick_seconds):
    """Turn one of our events into the invented API's shape."""
    base = {"seq": seq, "ts": _iso(e["tick"], tick_seconds)}
    k = e["kind"]
    if k == "auth":
        return {**base, "category": "AUTHN", "actor": {"account": e["user"]}, "source": _endpoint(e["src_ip"]),
                "target": {"node": e["host"]}, "result": "OK" if e["success"] else "FAIL"}
    if k == "conn":
        return {**base, "category": "NETFLOW", "source": _endpoint(e["src_ip"]),
                "target": {"node": e["dst_host"], "port": e["port"]}}
    if k == "proc":
        return {**base, "category": "EXEC", "actor": {"account": e["user"]}, "target": {"node": e["host"]},
                "detail": {"image": e["name"]}}
    if k == "transfer":
        return {**base, "category": "EGRESS", "source": {"node": e["host"]}, "target": {"addr": e["dst_ip"]},
                "detail": {"octets": e["bytes"]}}
    return {**base, "category": "IAM", "actor": {"account": e["user"]}, "target": {"node": e["host"]},
            "detail": {"group": e["group"]}}


class Range:
    def __init__(self, sim, tick_seconds=0.2, max_ticks=100):
        self.sim, self.tick_seconds, self.max_ticks = sim, tick_seconds, max_ticks
        self.lock = threading.Lock()
        self.records = []
        self.action_id = 0

    def run_clock(self):
        while True:
            time.sleep(self.tick_seconds)
            with self.lock:
                if self.sim.stopped or self.sim.won or self.sim.tick >= self.max_ticks:
                    return
                before = len(self.sim.events)
                self.sim.step_once()
                for e in self.sim.events[before:]:
                    self.records.append(to_record(len(self.records) + 1, e, self.tick_seconds))

    def status(self):
        s = self.sim
        if s.stopped or s.won or s.tick >= self.max_ticks:
            from shared.arena.sim import ROUND_TICKS, STAGES, Result
            end = max(ROUND_TICKS, s.tick)
            downtime = sum(end - since for since in s.innocent_down.values())
            r = Result(s.stopped, STAGES[s.stage_index], s.stage_index, s.tick, s.false_positives, [], downtime)
            return {"state": "contained" if s.stopped else "breached", "score": r.score,
                    "score_no_penalty": r.score_no_penalty, "wrong_actions": s.false_positives}
        return {"state": "running"}


def make_handler(rng):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self):
            if self.headers.get("X-Range-Token") != TOKEN:
                self._send(401, {"error": "missing or wrong X-Range-Token"})
                return False
            return True

        def do_GET(self):
            if not self._authorized():
                return
            url = urlparse(self.path)
            q = parse_qs(url.query)
            with rng.lock:
                if url.path == "/v2/clock":
                    self._send(200, {"now": _iso(rng.sim.tick, rng.tick_seconds), "started": _iso(0, rng.tick_seconds),
                                     "tick_seconds": rng.tick_seconds})
                elif url.path == "/v2/status":
                    self._send(200, rng.status())
                elif url.path == "/v2/telemetry":
                    after = int(q.get("after", ["0"])[0])
                    limit = int(q.get("limit", ["500"])[0])
                    out = [r for r in rng.records if r["seq"] > after][:limit]
                    self._send(200, {"records": out, "next_cursor": out[-1]["seq"] if out else after})
                elif url.path == "/v2/playbook":
                    self._send(200, {"ops": list(OPS)})
                else:
                    self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authorized():
                return
            if urlparse(self.path).path != "/v2/response":
                return self._send(404, {"error": "not found"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "body is not JSON"})
            op, subject = body.get("op"), body.get("subject")
            if op not in OPS or not subject:
                return self._send(400, {"error": f"op must be one of {list(OPS)} and subject is required"})
            with rng.lock:
                rng.sim.take_action(OPS[op], subject)
                rng.action_id += 1
                self._send(200, {"accepted": True, "id": rng.action_id})
    return Handler


def serve(port=8765, attacker="standard", busy=False, seed=0, tick_seconds=0.2):
    rng = Range(Simulation(seed=seed, attacker=attacker, busy=busy, noise=3.0 if busy else 1.0), tick_seconds)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(rng))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=rng.run_clock, daemon=True).start()
    return server, rng


def main():
    p = argparse.ArgumentParser(description="Invented arena API for practice (local only)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--attacker", choices=ATTACKERS, default="standard")
    p.add_argument("--busy", action="store_true")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--tick-seconds", type=float, default=0.5)
    args = p.parse_args()
    server, rng = serve(args.port, args.attacker, args.busy, args.seed, args.tick_seconds)
    print(f"Range API v2 (invented) on http://127.0.0.1:{args.port}  token: {TOKEN}")
    print("Docs: shared/connect/practice/API.md. Ctrl+C to stop.")
    try:
        while rng.status()["state"] == "running":
            time.sleep(0.5)
        print("finished:", rng.status())
        time.sleep(5)  # let the agent read the final status
    except KeyboardInterrupt:
        pass
    server.shutdown()


if __name__ == "__main__":
    main()
