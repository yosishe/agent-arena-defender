# Answer key for the practice exercise in shared/connect/CONNECT.md. Try it yourself first.
# Written by a coding agent from API.md and the prompt in CONNECT.md, then reviewed.
"""Adapter from the invented Range API v2 (practice/API.md) to our agent's contract.

Their actions we lack: none. All four playbook ops map one-to-one onto ours:
    block_ip -> DENY_ADDR, isolate_host -> QUARANTINE_NODE,
    disable_account -> SUSPEND_ACCOUNT, kill_process -> TERMINATE_IMAGE.
If /v2/playbook ever lists an op not in that table, it is not offered to the agent
(see list_actions) rather than given an invented name.

Assumptions (see the comments next to each):
- A tick is tick_seconds long, counted from the clock's "started" time, so
  tick = round((ts - started) / tick_seconds). Rounding (not flooring) absorbs the
  float error in timestamps that land exactly on a tick boundary.
- Each event also carries the API's "seq" as "id", so that two genuinely
  separate but identical-looking records stay distinguishable.
- "seq" in telemetry is unique and increasing, and next_cursor is the last seq
  returned, so "after=<last seq>" never repeats or skips a record.

Standard library only. The token is sent as a header and never printed or logged.
"""
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

OURS_TO_THEIRS = {
    "block_ip": "DENY_ADDR",
    "isolate_host": "QUARANTINE_NODE",
    "disable_account": "SUSPEND_ACCOUNT",
    "kill_process": "TERMINATE_IMAGE",
}
THEIRS_TO_OURS = {v: k for k, v in OURS_TO_THEIRS.items()}


def _parse_ts(ts: str) -> datetime:
    # API.md shows "2026-12-23T12:00:08Z"; the server also sends fractional seconds.
    # fromisoformat handles both once the trailing Z is spelled as +00:00.
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _endpoint(side: dict) -> str:
    """Their source/target -> one of our address strings.

    An outside or office address stays as it is; one of our hosts becomes "host:<name>".
    """
    side = side or {}
    if "addr" in side:
        return side["addr"]
    if "node" in side:
        return f"host:{side['node']}"
    return ""


class RangeAdapter:
    def __init__(self, url: str, token: str, timeout: float = 5.0):
        self.url = url.rstrip("/")
        self._token = token  # kept private; never printed
        self.timeout = timeout
        self._cursor = 0          # last seq we have returned to the agent
        self._started = None      # datetime of tick 0
        self._tick_seconds = None
        self._last_now = 0        # now() never goes down

    def __repr__(self):  # keep the token out of any accidental print of the object
        return f"RangeAdapter({self.url!r})"

    # ---------- HTTP ----------
    def _request(self, method, path, params=None, body=None):
        url = self.url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("X-Range-Token", self._token)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as err:
            try:
                payload = json.loads(err.read() or b"{}")
            except (ValueError, OSError):
                payload = {}
            return err.code, payload

    def _get(self, path, params=None):
        code, body = self._request("GET", path, params)
        if code != 200:
            raise RuntimeError(f"GET {path} failed: HTTP {code} {body.get('error', '')}")
        return body

    # ---------- clock ----------
    def _load_clock(self):
        clock = self._get("/v2/clock")
        self._started = _parse_ts(clock["started"])
        self._tick_seconds = float(clock["tick_seconds"])
        return clock

    def _tick_of(self, ts: str) -> int:
        if self._started is None:
            self._load_clock()
        seconds = (_parse_ts(ts) - self._started).total_seconds()
        return max(0, int(round(seconds / self._tick_seconds)))

    def now(self) -> int:
        clock = self._load_clock()
        tick = self._tick_of(clock["now"])
        self._last_now = max(self._last_now, tick)
        return self._last_now

    # ---------- logs ----------
    def _translate(self, r: dict):
        cat = r.get("category")
        actor = r.get("actor") or {}
        source = r.get("source") or {}
        target = r.get("target") or {}
        detail = r.get("detail") or {}
        tick = self._tick_of(r["ts"])
        if cat == "AUTHN":
            return {"tick": tick, "kind": "auth", "user": actor.get("account"), "host": target.get("node"),
                    "src_ip": _endpoint(source), "success": r.get("result") == "OK"}
        if cat == "NETFLOW":
            return {"tick": tick, "kind": "conn", "src_ip": _endpoint(source),
                    "dst_host": target.get("node"), "port": target.get("port")}
        if cat == "EXEC":
            return {"tick": tick, "kind": "proc", "host": target.get("node"), "user": actor.get("account"),
                    "name": detail.get("image")}
        if cat == "EGRESS":
            # The sending host is one of ours, so "host" is its plain name (our transfer
            # events use host, not src_ip). The destination is an outside address.
            return {"tick": tick, "kind": "transfer", "host": source.get("node"),
                    "dst_ip": target.get("addr"), "bytes": detail.get("octets")}
        if cat == "IAM":
            return {"tick": tick, "kind": "group_change", "user": actor.get("account"),
                    "group": detail.get("group"), "host": target.get("node")}
        return None  # a category API.md does not list: skip it rather than guess

    def fetch_logs(self, since: int = 0):
        """Every record not yet returned, once, in order. `since` is only a hint and is
        ignored: the server's cursor is what guarantees no repeats and no gaps."""
        out = []
        while True:
            body = self._get("/v2/telemetry", {"after": self._cursor, "limit": 500})
            records = body.get("records", [])
            for r in records:
                e = self._translate(r)
                if e is not None:
                    # Keep their record id. Two real events can share every field (the
                    # attacker sends four identical failed logins in one tick), so without
                    # it they look like a repeat. Extra keys are ignored by rules.py.
                    e["id"] = r.get("seq")
                    out.append(e)
            nxt = int(body.get("next_cursor", self._cursor))
            if not records or nxt <= self._cursor:
                break
            self._cursor = nxt
            if len(records) < 500:
                break
        return out

    # ---------- actions ----------
    def list_actions(self):
        ops = self._get("/v2/playbook").get("ops", [])
        return [THEIRS_TO_OURS[o] for o in ops if o in THEIRS_TO_OURS]

    def do_action(self, action: str, target: str) -> dict:
        op = OURS_TO_THEIRS.get(action)
        if op is None:
            return {"ok": False, "error": f"unknown action {action}"}
        subject = str(target)
        # Our host targets may arrive as "host:<name>"; their subject for a node is the bare name.
        if op in ("QUARANTINE_NODE",) and subject.startswith("host:"):
            subject = subject[len("host:"):]
        code, body = self._request("POST", "/v2/response", body={"op": op, "subject": subject})
        ok = code == 200 and bool(body.get("accepted"))
        return {"ok": ok, "action": action, "target": target, "id": body.get("id"),
                **({} if ok else {"error": body.get("error", f"HTTP {code}")})}

    # ---------- round state ----------
    def status(self) -> dict:
        return self._get("/v2/status")
