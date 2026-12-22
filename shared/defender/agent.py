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
MAX_ACTIONS_PER_TICK = 3  # guard against a model that blocks everything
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
    def __init__(self, adapter, brain="rules", prompt_version="v1", log_path=None):
        self.adapter = adapter
        self.brain = brain
        self.window = []            # recent events
        self.last_tick_seen = 0
        self.done = set()           # (action, target) already taken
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
        self.window = [e for e in self.window + new if e["tick"] > now - WINDOW_TICKS]
        findings = [f for f in rules.detect(self.window) if (f[1], f[2]) not in self.done]
        if not findings:
            return
        if self.brain == "rules":
            decisions = [{"action": a, "target": t, "reason": s} for s, a, t in findings]
        else:
            try:
                decisions = self._ask_haiku(now, findings)
            except Exception as err:  # network, rate limit, budget: keep defending with the rules
                self._log({"tick": now, "model_error": repr(err)})
                decisions = [{"action": a, "target": t, "reason": f"fallback: {s}"} for s, a, t in findings]
        for d in decisions[:MAX_ACTIONS_PER_TICK]:
            key = (d["action"], d["target"])
            if key in self.done:
                continue
            result = self.adapter.do_action(d["action"], d["target"])
            self.done.add(key)
            self.memory.append(f"tick {now}: {d['action']} {d['target']} ({d['reason']})")
            self._log({"tick": now, "decision": d, "result": result, "findings": findings})

    # ---------- the model ----------
    def _client_or_none(self):
        if self._client is None:
            import anthropic  # only needed for the haiku brain
            self._client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from the environment
        return self._client

    def _summary(self, now, findings):
        counts = Counter(e["kind"] for e in self.window)
        lines = [f"Tick {now}. Events in the last {WINDOW_TICKS} ticks: {dict(counts)}.", "",
                 "Detector findings (signal -> suggested action):"]
        lines += [f"- {s} -> {a} {t}" for s, a, t in findings]
        suspicious = [e for e in self.window if e["kind"] in ("group_change", "transfer", "proc")
                      or (e["kind"] == "auth" and not e["success"])][-15:]
        lines += ["", "Recent events worth a look (JSON):"] + [json.dumps(e) for e in suspicious]
        lines += ["", "Actions you already took:"] + (self.memory[-10:] or ["none yet"])
        return "\n".join(lines)

    def _ask_haiku(self, now, findings):
        client = self._client_or_none()
        response = client.messages.create(
            model=MODEL,
            max_tokens=2000,
            output_config={"effort": "low"},   # fast and cheap; raise it only if eval shows a gain
            system=self.system_prompt,
            tools=[TAKE_ACTION_TOOL],
            messages=[{"role": "user", "content": self._summary(now, findings)}],
        )
        self.usage["input_tokens"] += response.usage.input_tokens
        self.usage["output_tokens"] += response.usage.output_tokens
        self.usage["calls"] += 1
        if response.stop_reason == "refusal":
            self._log({"tick": now, "refusal": True})
            return []   # fall back to doing nothing this tick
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
    p.add_argument("--prompt", default="v1")
    args = p.parse_args()
    if args.brain == "haiku" and not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Set ANTHROPIC_API_KEY in your shell first. Never write it into a file in this repo.")
    RUNS_DIR.mkdir(exist_ok=True)
    log_path = RUNS_DIR / f"run-{int(time.time())}-{args.brain}-s{args.seed}.jsonl"
    sim = Simulation(seed=args.seed, adaptive=args.adaptive, attacker=args.attacker,
                     busy=args.busy, noise=3.0 if args.busy else 1.0)
    defender = Defender(PracticeAdapter(sim), brain=args.brain, prompt_version=args.prompt, log_path=log_path)
    result = sim.run(defender)
    print(f"attacker={sim.attacker} busy={args.busy} stopped={result.stopped} stage={result.stage_reached} "
          f"ticks={result.ticks} wrong_actions={result.false_positives} "
          f"score={result.score} score_no_penalty={result.score_no_penalty}")
    for a in result.actions:
        print(f"  tick {a['tick']}: {a['action']} {a['target']}")
    if args.brain == "haiku":
        print(f"model calls={defender.usage['calls']} estimated cost=${defender.cost_usd():.4f}")
    print(f"decision log: {log_path}")


if __name__ == "__main__":
    main()
