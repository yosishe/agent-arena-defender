"""The slow lane: ask claude-haiku-5-5 about one case, in the background.

Every answer that is not a clean decision (refused, cut off, late, an error) comes back as
"none", and the defender carries on as if no model existed.
"""
import json
import random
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


def case_text(q, what_it_does):
    """What Haiku reads. The '<' is removed from log text, so nobody can close the tag from inside a log."""
    def clean(text):
        return str(text).replace("<", "(")

    case = q["case"]
    lines = [f"Time now: tick {q['now']}.",
             f"Proposed action: {case.action} on {clean(case.target)}. It {what_it_does}.",
             "", "What the code noticed:", *(f"- {clean(s)}" for s in case.signs.values())]
    if q["known_addresses"]:
        lines += ["", "Addresses this account logged in from earlier: " + clean(", ".join(q["known_addresses"]))]
    lines += ["", "Other unclear signs in the network right now:"]
    lines += [f"- {clean(o.target)}: {clean('; '.join(o.signs.values()))}" for o in q["elsewhere"]] or ["none"]
    lines += ["", "Actions already taken: " + (clean(", ".join(q["done"])) or "none"),
              "", "Recent events around this target, oldest first:", "<log_data>",
              *(clean(json.dumps(e, ensure_ascii=False)) for e in q["events"]), "</log_data>"]
    return "\n".join(lines)


EVERYTHING = """
In this event you decide every action, the clear cases included. A case with two or more different signs is usually a real attack, and nobody acts on it if you wait. There, choose "act" unless ordinary work clearly explains all the signs together.
"""


def system_prompt(challenge):
    everything = "" if challenge["who_may_act"] == "code_and_haiku" else EVERYTHING
    return PROMPT.read_text(encoding="utf-8") + everything + f"\nWhat the attacker is after, as far as we know: {challenge['attacker_goal']}.\n"


def ask_once(client, system, text, effort="low", forced=False):
    """One call. Returns {"decision": "act" | "wait" | "none", ...} and never raises."""
    start = time.monotonic()
    out = {"decision": "none", "why": "", "evidence": "", "tokens_in": 0, "tokens_out": 0}
    try:
        r = client.messages.create(
            model=MODEL,
            max_tokens=3000,                      # thinking counts here too: too low, and the answer is cut off
            output_config={"effort": effort},
            system=system,
            tools=[DECIDE],
            # forced = answer at once without thinking. Faster, maybe less accurate: measure it
            tool_choice={"type": "tool", "name": "decide"} if forced else {"type": "auto"},
            messages=[{"role": "user", "content": text}],
        )
        out.update(tokens_in=r.usage.input_tokens, tokens_out=r.usage.output_tokens)
        answers = [b.input for b in r.content if b.type == "tool_use" and b.name == "decide"]
        if r.stop_reason != "tool_use":
            out["why"] = {"refusal": "refused", "max_tokens": "cut off"}.get(r.stop_reason, "no decision")
        elif not answers or answers[0].get("decision") not in ("act", "wait"):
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


def cost(answers):
    return sum(a["tokens_in"] * PRICE_IN + a["tokens_out"] * PRICE_OUT for a in answers) / 1_000_000


class HaikuJudge:
    def __init__(self, client, challenge, effort="low", forced=False, max_usd=1.0, workers=3):
        self.client, self.effort, self.forced, self.max_usd = client, effort, forced, max_usd
        self.system = system_prompt(challenge)
        self.meaning = {a: v["what_it_does"] for a, v in challenge["actions"].items()}
        self.pool = ThreadPoolExecutor(max_workers=workers)
        self.workers, self.waiting, self.answers = workers, [], []
        self.asked = {}                           # future -> the question, kept so real cases can become an exam
        self.failures, self.rest_until = 0, 0.0

    def ask(self, question):
        """Returns True if the question was sent. Never waits."""
        if (len(self.waiting) >= self.workers or time.monotonic() < self.rest_until
                or cost(self.answers) >= self.max_usd):
            return False
        case = question["case"]
        text = case_text(question, self.meaning[case.action])
        future = self.pool.submit(ask_once, self.client, self.system, text, self.effort, self.forced)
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
        if self.failures >= 3:                    # the model is down: stop asking for a while, code is enough
            self.failures, self.rest_until = 0, time.monotonic() + 15
        return ready

    def as_exam(self):
        """Every question and answer. A person fills in "right", and `measure --cases` can use the file."""
        return {"tune": [{**q, "answer": f.result()} for f, q in self.asked.items() if f.done() and not f.cancelled()]}

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)


class StandInJudge:
    """Stands in for Haiku in free tests. It knows the truth and errs at rates we choose, so it
    shows what the structure around the model is worth, and nothing about Haiku.
    rates = (how often it acts on something innocent, how often it waits on a real attack)"""

    def __init__(self, sim, rates, ticks):
        self.sim, self.rates, self.ticks = sim, rates, ticks
        self.rng = random.Random(f"judge-{sim.attacker_ip}-{sim.tick}")
        self.waiting = []

    def ask(self, question):
        import arenas
        case = question["case"]
        right = arenas.is_right(self.sim, case.action, case.target)
        act = right != (self.rng.random() < self.rates[1 if right else 0])
        self.waiting.append((question["now"] + self.ticks, case.key, {"decision": "act" if act else "wait"}))
        return True

    def collect(self, now):
        ready = [(key, verdict) for due, key, verdict in self.waiting if due <= now]
        self.waiting = [w for w in self.waiting if w[0] > now]
        return ready
