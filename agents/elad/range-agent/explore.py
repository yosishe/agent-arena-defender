"""Exploration mode: detect the attack, never stop it, and record how it unfolds (elad-agent).

The same detectors and the same Haiku questions as `agent.py`, but no action is ever sent,
so the attacker goes on to its later stages. Output (in --out, never commit it):
    report.md       attack stages per machine, and what the defender would have done
    timeline.jsonl  every sign, verdict and encrypted machine, as they appear
    rows.jsonl      every log row pulled, to find what the detectors missed
    scorecard.json  the grade, if the run ends while this is watching (needs --token)

This is a study tool: the run it watches will be lost, so do not use it for a scored run.
"""

import argparse
import json
import os
import threading
import time

import agent

# The only client calls exploration may make. Everything else changes the world.
READ_ONLY = ("hosts", "host", "logs", "scorecard", "report_ai_usage")

STAGES = {
    "exec": "Execution",
    "persist": "Persistence",
    "cred": "Credential access",
    "lateral": "Lateral movement",
    "net": "Command and control / exfiltration",
    "evasion": "Defense evasion / impact",
    "page": "Host page anomaly",
}

# Much higher than the defender's cap: here completeness matters more than query cost
EXPLORE_MAX_ROWS = 20000


class ReadOnlyClient:
    """Passes reads through and refuses everything else, whatever the caller does."""

    def __init__(self, client):
        self._client = client
        self.card = None

    def __getattr__(self, name):
        if name not in READ_ONLY:
            raise PermissionError("exploration mode: '%s' is blocked" % name)
        return getattr(self._client, name)

    def scorecard(self):
        self.card = self._client.scorecard()
        return self.card


class Explorer(agent.Defender):
    def __init__(self, client, out_dir, model=agent.DEFAULT_MODEL):
        super().__init__(ReadOnlyClient(client), model)
        os.makedirs(out_dir, exist_ok=True)
        self.out_dir = out_dir
        self.events = []
        self.latest_ts = ""          # newest log time seen, for signs that carry none
        self._noted = set()
        self._write_lock = threading.Lock()

    # ---------- recording ----------
    def _append(self, name, records):
        with self._write_lock:
            with open(os.path.join(self.out_dir, name), "a", encoding="utf-8") as f:
                for rec in records:
                    f.write(json.dumps(rec, default=str) + "\n")

    def note(self, kind, key, **fields):
        """Record an event once. `key` says what makes it the same event."""
        if (kind,) + key in self._noted:
            return
        self._noted.add((kind,) + key)
        event = dict(kind=kind, after_s=round(time.time() - agent.T0, 1), seen_at=self.latest_ts, **fields)
        self.events.append(event)
        self._append("timeline.jsonl", [event])

    def case(self, name_or_ip):
        hid = self.resolve_host(name_or_ip)
        is_new = hid is not None and hid not in self.cases
        k = super().case(name_or_ip)
        if is_new:
            add = k.add

            # Case keeps only the strongest sign per name, so capture each one on the way in
            def recording_add(name, weight, bucket, text, ts="", feature=None):
                clean_text = agent.clean(text, 260)
                self.note("sign", (k.host, name, clean_text), host=k.host, sign=name, bucket=bucket,
                          weight=weight, ts=str(ts or ""), text=clean_text)
                return add(name, weight, bucket, text, ts, feature)

            k.add = recording_add
        return k

    def pull(self, kind, first=600, max_rows=agent.MAX_PULL_ROWS, known_total=None):
        rows = super().pull(kind, first, max(max_rows, EXPLORE_MAX_ROWS), known_total)
        if rows:
            self.latest_ts = max([self.latest_ts] + [str(r.get("timestamp") or "") for r in rows])
            self._append("rows.jsonl", [{"source": kind, "row": r} for r in rows])
        return rows

    def inventory(self):
        super().inventory()
        for hid, h in self.hosts.items():
            if h.get("encrypted"):
                self.note("encrypted", (hid,), host=hid)

    def probe_unread_sources(self, round_num):
        """Read every source every round: a later stage may show up only in a quiet one."""
        for kind in ("eventlog", "network") + agent.UNREAD_SOURCES:
            if kind in self.unsupported_sources:
                continue
            try:
                self.feed(kind, self.pull(kind))
            except Exception as e:
                agent.log("could not read", kind, repr(e)[:120])
        self.inventory()
        self.write_report()

    # ---------- detect, but never act ----------
    def _decide_one_case(self, k, opts):
        k, opts, picks, why, elapsed = super()._decide_one_case(k, opts)
        if why == "outage-skip":
            return k, opts, picks, why, elapsed
        would = [opts[i][2] for i in picks]
        signs = sorted(k.active_signs(self.baseline))
        self.note("detected" if picks else "declined", (k.host, tuple(signs), tuple(would)),
                  host=k.host, signs=signs, would=would, why=why)
        if picks:
            agent.log("DETECTED", k.host, "(not stopping) would:", "; ".join(would))
            if len(k.buckets(self.baseline)) >= 2:
                self.campaign.record(k)
        # No picks go back, so nothing runs and the question is repeated only when the case changes
        return k, opts, [], why, elapsed

    def act(self, name, args):
        """Reached by the ransomware and account paths: note the intent and do nothing."""
        self.note("would_do", (name,) + tuple(args), action=name, args=list(args))
        if name == "disable_account":
            # Mark as answered, or the same account is put to Haiku again every round
            user = args[0]
            desc = self.backdoors.get(user) or self.escalated_accounts.get(user, ("", ""))[1]
            self.refused["acct:" + user] = desc
        return False

    # ---------- report ----------
    def write_report(self):
        events = list(self.events)
        signs = [e for e in events if e["kind"] == "sign"]
        grouped = {}
        for e in signs:
            grouped.setdefault((e["host"], e["sign"]), []).append(e)

        def when(e):
            return e.get("ts") or e["seen_at"]

        lines = ["# Exploration report", "", "Nothing was stopped. Times are the range's log times.", "",
                 "## Attack timeline (first time each sign appeared on a machine)", "",
                 "| Log time | Machine | Stage | Sign | Times | Example |",
                 "|---|---|---|---|---|---|"]
        for (hid, sign), seen in sorted(grouped.items(), key=lambda g: min(map(when, g[1]))):
            first = min(seen, key=when)
            common = self.cases.get(hid) and sign not in self.cases[hid].active_signs(self.baseline)
            lines.append("| %s | %s | %s | %s%s | %d | %s |" % (
                when(first), hid, STAGES.get(first["bucket"], first["bucket"]), sign,
                " (common fleet-wide)" if common else "", len(seen), first["text"].replace("|", "\\|")))

        lines += ["", "## Verdicts and what the defender would have done", ""]
        for e in events:
            if e["kind"] in ("detected", "declined"):
                lines.append("- +%ss %s **%s** (%s): %s. %s" % (
                    e["after_s"], e["host"], e["kind"], ", ".join(e["signs"]),
                    "; ".join(e["would"]) or "no action", e["why"]))
            elif e["kind"] == "would_do":
                lines.append("- +%ss would %s %s" % (e["after_s"], e["action"], " ".join(map(str, e["args"]))))

        lines += ["", "## Encrypted machines", ""]
        lines += ["- %s (noticed at %s)" % (e["host"], e["seen_at"]) for e in events if e["kind"] == "encrypted"] \
            or ["- none seen"]

        with self._write_lock:
            with open(os.path.join(self.out_dir, "report.md"), "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

    def run(self, interval, iterations):
        try:
            super().run(interval, iterations)
        finally:
            # Also on Ctrl-C: collect the last rows, then keep what was learned
            try:
                if self.hosts:
                    self.probe_unread_sources(0)
                    self.feed("sysmon", self.pull("sysmon", 1200))
            finally:
                self.write_report()
                if self.c.card is not None:
                    with open(os.path.join(self.out_dir, "scorecard.json"), "w", encoding="utf-8") as f:
                        json.dump(self.c.card, f, indent=2)
                agent.log("exploration saved to", self.out_dir)


def main():
    p = argparse.ArgumentParser(description="Watch an attack without stopping it")
    p.add_argument("--api", default=os.environ.get("RANGE_API", "http://localhost:8000"))
    p.add_argument("--token", default=os.environ.get("TOKEN", ""))
    p.add_argument("--api-key", default=os.environ.get("RANGE_KEY", ""))
    p.add_argument("--model", default=agent.DEFAULT_MODEL)
    p.add_argument("--interval", type=float, default=1.0)
    p.add_argument("--iterations", type=int, default=0, help="0 = until the run ends or Ctrl-C")
    p.add_argument("--out", default=os.path.join("runs", time.strftime("explore-%Y%m%d-%H%M%S")))
    args = p.parse_args()
    # An attack that spreads must not be trimmed to the defender's few worst cases
    agent.MAX_CASES = 1000
    client = agent.RangeClient(args.api, api_key=args.api_key, token=args.token, dry_run=True)
    try:
        Explorer(client, args.out, args.model).run(args.interval, args.iterations)
    except KeyboardInterrupt:
        agent.log("stopped by user")


if __name__ == "__main__":
    main()
