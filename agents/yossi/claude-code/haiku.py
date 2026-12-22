"""The slow lane: ask claude-haiku-5-5 about one case, in the background.

Every answer that is not a clean decision (refused, cut off, late, an error) comes back as
"none", and the defender carries on as if no model existed.
"""
import json
import os
import random
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MODEL = "claude-haiku-5-5"            # required by the organizers
PRICE_IN, PRICE_OUT = 0.10, 0.50      # USD per million tokens, for prompts up to 100K. Read 22.12.2026
PROMPT = Path(__file__).resolve().parent / "prompt.md"

DECIDE = {
    "name": "decide",
    "description": "Give your decision on the case: act now, or wait for another sign.",
    "input_schema": {
        "type": "object",
        "properties": {
            "decision": {"type": "string", "enum": ["act", "wait"]},
            "evidence": {"type": "string", "description": "The one piece of evidence that settled it, up to 12 words"},
        },
        "required": ["decision", "evidence"],
        "additionalProperties": False,
    },
    "strict": True,
}


AHEAD = ("On this case you may also answer \"next_sign\": then the action is carried out by itself if one more, different sign "
         "appears on this target, and you are not asked again. Choose it when you would not act now, but would after another sign. "
         "Choose \"wait\" only if this target is plainly doing its routine work.")


def decide_tool(ahead):
    """The same tool, with one more possible answer."""
    if not ahead:
        return DECIDE
    tool = json.loads(json.dumps(DECIDE))
    tool["description"] = "Give your decision on the case: act now, act if one more sign appears, or wait."
    tool["input_schema"]["properties"]["decision"]["enum"].append("next_sign")
    return tool


def case_text(q, what_it_does):
    """What Haiku reads. The '<' is removed from log text, so nobody can close the tag from inside a log."""
    def clean(text):
        return str(text).replace("<", "(")

    case = q["case"]
    lines = [f"Time now: tick {q['now']}.",
             f"Proposed action: {case.action} on {clean(case.target)}. It {what_it_does}.",
             "", "What the code noticed:"]
    counts, ticks = q["usual"]() or (None, 0)
    for name, text in case.signs.items():
        lines.append(f"- {clean(text)}")
        if counts is not None:
            n = counts.get((case.action, name), 0)
            lines.append(f"  On an ordinary day without an attacker, this sign appeared on {n or 'no'} target{'s' * (n != 1)} in {ticks} ticks.")
    if q.get("clear"):
        lines += ["", CLEAR.format(n=case.points)]
    if q.get("ahead"):
        lines += ["", AHEAD]
    if q["known_addresses"]:
        lines += ["", "Addresses this account logged in from earlier: " + clean(", ".join(q["known_addresses"]))]
    lines += ["", "Other unclear signs in the network right now:"]
    lines += [f"- {clean(o.target)}: {clean('; '.join(o.signs.values()))}" for o in q["elsewhere"]] or ["none"]
    lines += ["", "Actions already taken: " + (clean(", ".join(q["done"])) or "none"),
              "", "Recent events around this target, oldest first:", "<log_data>",
              *(clean(json.dumps(e, ensure_ascii=False)) for e in q["events"]), "</log_data>"]
    return "\n".join(lines)


EVERYTHING = """
In this event you decide every action, so clear cases come to you too. They are marked as clear. Judge all the others as described above.
"""
CLEAR = ("This is a clear case: it has {n} different signs. That is usually a real attack, and nobody acts on it if you wait. "
         "Choose \"act\" unless ordinary work clearly explains all the signs together.")


def system_prompt(challenge):
    everything = "" if challenge["who_may_act"] == "code_and_haiku" else EVERYTHING
    return PROMPT.read_text(encoding="utf-8") + everything + f"\nWhat the attacker is after, as far as we know: {challenge['attacker_goal']}.\n"


def ask_once(client, system, text, effort="low", forced=False, ahead=False):
    """One call. Returns {"decision": "act" | "wait" | "none", ...} and never raises."""
    start = time.monotonic()
    out = {"decision": "none", "why": "", "evidence": "", "tokens_in": 0, "tokens_out": 0}
    try:
        r = client.messages.create(
            model=MODEL,
            max_tokens=3000,                      # thinking counts here too: too low, and the answer is cut off
            output_config={"effort": effort},
            system=system,
            tools=[decide_tool(ahead)],
            # forced = answer at once without thinking. Faster, maybe less accurate: measure it
            tool_choice={"type": "tool", "name": "decide"} if forced else {"type": "auto"},
            messages=[{"role": "user", "content": text}],
        )
        out.update(tokens_in=r.usage.input_tokens, tokens_out=r.usage.output_tokens)
        if hasattr(r, "model_seconds"):           # through Claude Code: the call itself, without starting the program
            out["model_seconds"] = r.model_seconds
        answers = [b.input for b in r.content if b.type == "tool_use" and b.name == "decide"]
        if r.stop_reason != "tool_use":
            out["why"] = {"refusal": "refused", "max_tokens": "cut off"}.get(r.stop_reason, "no decision")
        elif not answers or answers[0].get("decision") not in ("act", "wait", *["next_sign"] * ahead):
            out["why"] = "no decision"
        else:
            out.update(decision=answers[0]["decision"], evidence=str(answers[0].get("evidence", ""))[:100])
    except Exception as err:                      # timeout, network, rate limit, no credit
        out["why"] = "too slow" if "timeout" in type(err).__name__.lower() else f"error: {type(err).__name__}: {err}"[:200]
    out["seconds"] = round(time.monotonic() - start, 2)
    return out


def make_client(timeout_s):
    import anthropic                              # needed only for the real model. Reads ANTHROPIC_API_KEY
    return anthropic.Anthropic(timeout=timeout_s, max_retries=0)


class _Box:
    def __init__(self, **k):
        self.__dict__.update(k)


class ClaudeCodeClient:
    """Asks the same model through `claude -p`, signed in to a Claude account, so no API key is needed.
    Same prompt, same model, same answer format. What differs from the API:
    - every call starts a program, so "seconds" is not Haiku's speed in the event
    - the answer comes back through Claude Code's own output tool, and it can't be forced (no --forced)
    It has no tools, reads no CLAUDE.md, and runs in an empty folder."""

    def __init__(self, timeout_s):
        self.timeout_s, self.messages = timeout_s, self
        self.folder = tempfile.mkdtemp(prefix="haiku-")
        # an API key in the terminal would win over the account, and the calls would be billed to it
        self.env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}

    def create(self, *, model, system, messages, tools, output_config, tool_choice, max_tokens):
        if tool_choice["type"] != "auto":
            raise ValueError("--forced does not exist through Claude Code, only through the API")
        run = subprocess.run(
            ["claude", "-p", "--model", model, "--effort", output_config["effort"], "--system-prompt", system,
             "--json-schema", json.dumps(tools[0]["input_schema"]), "--output-format", "json",
             "--tools", "", "--safe-mode", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"],
            input=messages[0]["content"], capture_output=True, text=True, encoding="utf-8",
            cwd=self.folder, env={**self.env, "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(max_tokens)}, timeout=self.timeout_s)
        try:
            r = json.loads(run.stdout)
        except ValueError:
            raise RuntimeError(f"claude -p gave no answer: {(run.stderr or run.stdout).strip()[:150]}") from None
        used = [m for m in r.get("modelUsage", {}) if not m.startswith(model)]
        if used:
            raise RuntimeError(f"answered by another model: {', '.join(used)}")
        stop, answer, u = r.get("stop_reason"), r.get("structured_output"), r["usage"]
        if r.get("is_error") and stop not in ("refusal", "max_tokens"):
            raise RuntimeError(str(r.get("result") or r.get("subtype"))[:150])
        content = [_Box(type="tool_use", name="decide", input=answer)] if answer else []
        tokens_in = u["input_tokens"] + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0)
        return _Box(content=content, stop_reason="tool_use" if answer else stop, model_seconds=r["duration_api_ms"] / 1000,
                    usage=_Box(input_tokens=tokens_in, output_tokens=u["output_tokens"]))


def cost(answers):
    return sum(a["tokens_in"] * PRICE_IN + a["tokens_out"] * PRICE_OUT for a in answers) / 1_000_000


class HaikuJudge:
    def __init__(self, client, challenge, effort="low", forced=False, max_usd=1.0):
        self.client, self.effort, self.forced, self.max_usd = client, effort, forced, max_usd
        self.system = system_prompt(challenge)
        self.meaning = {a: v["what_it_does"] for a, v in challenge["actions"].items()}
        alone = challenge["who_may_act"] == "haiku_only"      # no code behind it, so more at once and a short pause
        self.workers, self.pause = (8, 2) if alone else (3, 15)
        self.pool = ThreadPoolExecutor(max_workers=self.workers)
        self.waiting, self.answers = [], []
        self.asked = {}                           # future -> the question, kept so real cases can become an exam
        self.failures, self.rest_until = 0, 0.0

    def ask(self, question):
        """Returns True if the question was sent. Never waits."""
        if (len(self.waiting) >= self.workers or time.monotonic() < self.rest_until
                or cost(self.answers) >= self.max_usd):
            return False
        case = question["case"]
        text = case_text(question, self.meaning[case.action])
        future = self.pool.submit(ask_once, self.client, self.system, text, self.effort, self.forced, question["ahead"])
        self.asked[future] = {"action": case.action, "signs": list(case.signs), "right": "?", "text": text}
        self.waiting.append((case.key, future))
        return True

    def collect(self, now):
        finished = [w for w in self.waiting if w[1].done()]
        self.waiting = [w for w in self.waiting if w not in finished]
        ready = [(key, f.result()) for key, f in finished]
        for _, answer in ready:
            self.answers.append(answer)
            self.failures = self.failures + 1 if answer["decision"] == "none" else 0
        if self.failures >= 3:                    # the model is down: stop asking for a while
            self.failures, self.rest_until = 0, time.monotonic() + self.pause
        return ready

    def as_exam(self):
        """Every question and answer. A person fills in "right", and `measure --cases` can use the file."""
        return {"tune": [{**q, "answer": f.result()} for f, q in self.asked.items() if f.done() and not f.cancelled()]}

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)


class ScheduledJudge:
    """The real model inside a practice game. The game stands still during the call, and the answer arrives
    a fixed number of ticks later. So a slow connection does not change the score: only the decisions do."""

    def __init__(self, client, challenge, sim, ticks, effort="low", forced=False):
        self.client, self.sim, self.ticks, self.effort, self.forced = client, sim, ticks, effort, forced
        self.system = system_prompt(challenge)
        self.meaning = {a: v["what_it_does"] for a, v in challenge["actions"].items()}
        self.waiting, self.asked = [], []

    def ask(self, question):
        import arenas
        case = question["case"]
        text = case_text(question, self.meaning[case.action])
        answer = ask_once(self.client, self.system, text, self.effort, self.forced, question["ahead"])
        self.asked.append({"action": case.action, "signs": list(case.signs), "text": text, "answer": answer,
                           "right": "act" if arenas.is_right(self.sim, case.action, case.target) else "wait"})
        self.waiting.append((question["now"] + self.ticks, case.key, answer))
        return True

    def collect(self, now):
        ready = [(key, answer) for due, key, answer in self.waiting if due <= now]
        self.waiting = [w for w in self.waiting if w[0] > now]
        return ready


class StandInJudge:
    """Stands in for Haiku in free tests. It knows the truth and errs at rates we choose, so it
    shows what the structure around the model is worth, and nothing about Haiku.
    rates = (how often it acts on something innocent, how often it waits on a real attack),
    or a dict with such a pair for each action. Those rates are for unclear cases. When Haiku decides the clear
    ones too, the real one approves nearly all of them, right or wrong (EXPERIMENTS.md, round 4), so this one does."""
    APPROVES_CLEAR = 0.95

    def __init__(self, sim, rates, ticks):
        self.sim, self.rates, self.ticks = sim, rates, ticks
        self.rng = random.Random(f"judge-{sim.attacker_ip}-{sim.tick}")
        self.waiting = []

    def ask(self, question):
        import arenas
        case = question["case"]
        right = arenas.is_right(self.sim, case.action, case.target)
        rates = self.rates[case.action] if isinstance(self.rates, dict) else self.rates
        luck = self.rng.random()
        act = luck < self.APPROVES_CLEAR if question["clear"] else right != (luck < rates[1 if right else 0])
        decision = "act" if act else "next_sign" if question["ahead"] and self.rng.random() < self.APPROVES_CLEAR else "wait"
        self.waiting.append((question["now"] + self.ticks, case.key, {"decision": decision}))
        return True

    def collect(self, now):
        ready = [(key, verdict) for due, key, verdict in self.waiting if due <= now]
        self.waiting = [w for w in self.waiting if w[0] > now]
        return ready
