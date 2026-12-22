"""The defender loop: observe, decide, act, remember.

Two brains share the same loop:
  - "rules": acts on the rule findings alone. Free, no API key needed.
  - "haiku": sends a short summary plus the findings to claude-haiku-5-5,
    which picks actions through one tool. Costs tokens.

Run from the repo root:
    python -m shared.defender.agent --brain rules --seed 3
    python -m shared.defender.agent --brain haiku --seed 3   # needs ANTHROPIC_API_KEY
"""
import argparse
import json
import os
import time
from collections import Counter
from pathlib import Path

from shared.arena.sim import ATTACKERS, Simulation
from shared.defender.adapter import PracticeAdapter
from shared.defender import rules

MODEL = "claude-haiku-5-5"
PROMPT_DIR = Path(__file__).resolve().parent.parent / "prompts"
RUNS_DIR = Path(__file__).resolve().parents[2] / "runs"   # git ignores runs/
WINDOW_TICKS = 6          # how far back the detectors look
HISTORY_TICKS = 24        # how far back the weak-signal hints look
LOOK_EVERY = 5            # with no findings, the model still takes a look this often (haiku brain only)
MAX_ACTIONS_PER_TICK = 3  # guard against a model that blocks everything
MAX_TRIES_PER_ACTION = 3  # a failed action is retried on later ticks, up to this many tries
MODEL_TIMEOUT_S = 8       # a slow model call must not freeze the defence while the clock runs
# Our estimate from the public price list, per million tokens. Check it on the day.
PRICE_IN, PRICE_OUT = 0.10, 0.50

TAKE_ACTION_TOOL = {
    "name": "take_action",
    "description": (
        "Take one defensive action in the network. Call it once per action. "
        "Do not call it when the evidence is weak: every wrong action costs points."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["block_ip", "isolate_host", "disable_account", "kill_process"]},
            "target": {"type": "string", "description": "IP, host name, user name or process name"},
            "reason": {"type": "string", "description": "One short sentence: which evidence led to this"},
        },
        "required": ["action", "target", "reason"],
    },
}


class Defender:
    def __init__(self, adapter, brain="rules", prompt_version="v2", log_path=None):
        self.adapter = adapter
        self.brain = brain
        self.window = []            # recent events, for the fixed detectors
        self.history = []           # a longer stretch, for the weak hints
        self.last_look = -LOOK_EVERY
        self.decisions = []         # every action taken, with its reason, for the debrief
        self.last_tick_seen = 0
        self.done = set()           # (action, target) already taken
        self.tries = Counter()      # (action, target) -> how many times we asked the arena
        self.memory = []            # short notes the model sees next time
        self.usage = Counter()
        self.log_path = log_path
        self.system_prompt = (PROMPT_DIR / f"{prompt_version}.md").read_text(encoding="utf-8")
        self._client = None

    # ---------- one tick ----------
    def __call__(self, _sim=None):
        now = self.adapter.now()
        new = self.adapter.fetch_logs(since=self.last_tick_seen + 1)
        self.last_tick_seen = now
        self.history = [e for e in self.history + new if e["tick"] > now - HISTORY_TICKS]
        self.window = [e for e in self.history if e["tick"] > now - WINDOW_TICKS]
        findings = [f for f in rules.detect(self.window) if (f[1], f[2]) not in self.done]
        fallback = [{"action": a, "target": t, "reason": f"fallback: {s}"} for s, a, t in findings]
        if self.brain == "rules":
            if not findings:
                return
            decisions = [{"action": a, "target": t, "reason": s} for s, a, t in findings]
        else:
            # The fixed detectors miss a quiet attacker, so the model also takes a periodic look
            # at weak hints over a longer history, even when nothing crossed a threshold.
            hints = rules.weak_signals(self.history)
            periodic = hints and now - self.last_look >= LOOK_EVERY
            if not findings and not periodic:
                return
            self.last_look = now
            try:
                decisions = self._ask_haiku(now, findings, hints)
            except Exception as err:  # network, rate limit, budget: keep defending with the rules
                self._log({"tick": now, "model_error": repr(err)})
                decisions = fallback
            if decisions is None:     # refused, cut off or unclear: act on the rules, like an error
                decisions = fallback
        for d in decisions[:MAX_ACTIONS_PER_TICK]:
            key = (d["action"], d["target"])
            if key in self.done:
                continue
            try:
                result = self.adapter.do_action(d["action"], d["target"])
            except Exception as err:  # the arena did not answer: count it as a failed try
                result = {"ok": False, "error": repr(err)}
            self.tries[key] += 1
            if not result.get("ok") and self.tries[key] < MAX_TRIES_PER_ACTION:
                self._log({"tick": now, "decision": d, "result": result, "will_retry": True})
                continue              # not marked done, so the next tick can try again
            self.done.add(key)
            # keep only a short reason: the model's free text can echo words planted in the logs
            self.memory.append(f"tick {now}: {d['action']} {d['target']} ({str(d.get('reason', ''))[:80]})")
            self.decisions.append({"tick": now, **d})
            self._log({"tick": now, "decision": d, "result": result, "findings": findings})

    # ---------- the model ----------
    def _client_or_none(self):
        if self._client is None:
            import anthropic  # only needed for the haiku brain
            # reads ANTHROPIC_API_KEY from the environment; a short timeout and one retry,
            # so a slow call falls back to the rules instead of freezing the defence
            self._client = anthropic.Anthropic(timeout=MODEL_TIMEOUT_S, max_retries=1)
        return self._client

    def _summary(self, now, findings, hints=()):
        counts = Counter(e["kind"] for e in self.window)
        lines = [f"Tick {now}. Events in the last {WINDOW_TICKS} ticks: {dict(counts)}.", "",
                 "Detector findings (signal -> suggested action):"]
        lines += [f"- {s} -> {a} {t}" for s, a, t in findings] or ["none"]
        lines += ["", f"Weak hints from the last {HISTORY_TICKS} ticks (not proof on their own):"]
        lines += [f"- {h}" for h in hints] or ["none"]
        def outside(e):
            src = str(e.get("src_ip", ""))
            return bool(src) and not src.startswith(("10.", "host:"))
        suspicious = [e for e in self.window if e["kind"] in ("group_change", "transfer", "proc")
                      or (e["kind"] == "auth" and not e["success"])
                      or (e["kind"] == "conn" and outside(e))][-15:]
        lines += ["", "Recent events worth a look (JSON):"] + [json.dumps(e) for e in suspicious]
        lines += ["", "Actions you already took:"] + (self.memory[-10:] or ["none yet"])
        return "\n".join(lines)

    def _ask_haiku(self, now, findings, hints=()):
        """Returns the model's actions, or None if it declined to answer."""
        client = self._client_or_none()
        response = client.messages.create(
            model=MODEL,
            max_tokens=2000,
            output_config={"effort": "low"},   # fast and cheap; raise it only if eval shows a gain
            system=self.system_prompt,
            tools=[TAKE_ACTION_TOOL],
            messages=[{"role": "user", "content": self._summary(now, findings, hints)}],
        )
        self.usage["input_tokens"] += response.usage.input_tokens
        self.usage["output_tokens"] += response.usage.output_tokens
        self.usage["calls"] += 1
        if response.stop_reason not in ("tool_use", "end_turn"):
            # "refusal", or "max_tokens" with a possibly cut-off answer: don't trust it
            self._log({"tick": now, "stop_reason": response.stop_reason})
            return None
        return [dict(b.input) for b in response.content if b.type == "tool_use" and b.name == "take_action"]

    def cost_usd(self):
        return (self.usage["input_tokens"] * PRICE_IN + self.usage["output_tokens"] * PRICE_OUT) / 1_000_000

    def _log(self, record):
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")


def main():
    p = argparse.ArgumentParser(description="Run the defender against the practice simulation")
    p.add_argument("--brain", choices=["rules", "haiku"], default="rules")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--adaptive", action="store_true", help="same as --attacker adaptive")
    p.add_argument("--attacker", choices=ATTACKERS, help="attacker style (our guess)")
    p.add_argument("--busy", action="store_true", help="busy office: normal activity that looks suspicious")
    p.add_argument("--delay", type=int, default=2, help="ticks between asking for an action and its effect")
    p.add_argument("--prompt", default="v2")
    p.add_argument("--debrief", action="store_true", help="print a plain-Hebrew debrief after the run")
    args = p.parse_args()
    if args.brain == "haiku" and not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Set ANTHROPIC_API_KEY in your shell first. Never write it into a file in this repo.")
    RUNS_DIR.mkdir(exist_ok=True)
    log_path = RUNS_DIR / f"run-{int(time.time())}-{args.brain}-s{args.seed}.jsonl"
    sim = Simulation(seed=args.seed, adaptive=args.adaptive, attacker=args.attacker,
                     busy=args.busy, noise=3.0 if args.busy else 1.0, delay=args.delay)
    defender = Defender(PracticeAdapter(sim), brain=args.brain, prompt_version=args.prompt, log_path=log_path)
    result = sim.run(defender)
    record = {"result": {**result.__dict__, "score": result.score, "score_no_penalty": result.score_no_penalty},
              "truth": sim.truth(), "decisions": defender.decisions}
    record_path = RUNS_DIR / f"{log_path.stem}-record.json"
    record_path.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"attacker={sim.attacker} busy={args.busy} stopped={result.stopped} stage={result.stage_reached} "
          f"ticks={result.ticks} wrong_actions={result.false_positives} "
          f"score={result.score} score_no_penalty={result.score_no_penalty}")
    for a in result.actions:
        print(f"  tick {a['tick']}: {a['action']} {a['target']}")
    if args.brain == "haiku":
        print(f"model calls={defender.usage['calls']} estimated cost=${defender.cost_usd():.4f}")
    print(f"decision log: {log_path}")
    print(f"debrief: python3 -m shared.debrief.debrief {record_path.relative_to(RUNS_DIR.parent)}")
    if args.debrief:
        from shared.debrief.debrief import debrief
        print()
        print(debrief(record))


if __name__ == "__main__":
    main()
