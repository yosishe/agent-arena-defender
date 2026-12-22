"""From the facts of a new challenge to a tuned agent. The Hebrew guide is ADAPT.md.

    python3 agents/yossi/claude-code/pipeline.py check   --challenge real
    python3 agents/yossi/claude-code/pipeline.py tune    --challenge real     # free, one to two minutes
    python3 agents/yossi/claude-code/pipeline.py measure --challenge real     # Haiku, about one cent
    python3 agents/yossi/claude-code/pipeline.py games   --challenge real     # whole games with the real Haiku
    python3 agents/yossi/claude-code/pipeline.py play    --challenge real --brain haiku
    python3 agents/yossi/claude-code/pipeline.py record  --adapter module:Class            # ordinary work, no actions
    python3 agents/yossi/claude-code/pipeline.py live    --challenge real --brain haiku --adapter module:Class

"real" is a folder under challenges/ that holds challenge.json.
"""
import argparse
import json
import math
import os
import shutil
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import Pool
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(HERE), str(REPO)]

import arenas
import bench
import challenge as ch
import exam
import haiku
import settings as st
from defender import Defender

RUNS = REPO / "runs"                      # git ignores it
TUNE_SEEDS, CONFIRM_SEEDS, CHECK_SEEDS = range(0, 8), range(2000, 2008), range(5000, 5012)
MIN_GAIN = 0.5                            # smaller differences are noise, not a reason to change

# One knob at a time. Each line: the setting, and the other values worth trying.
KNOBS = [
    ("act_at", [{"block_ip": n} for n in (1, 3)]),
    ("act_at", [{"disable_account": n} for n in (1, 3)]),
    ("act_at", [{"isolate_host": n} for n in (1, 3, 4)]),
    ("act_at", [{"kill_process": 1}]),
    ("memory_ticks", [6, 12, 48]),
    ("ask_model_at", [{"block_ip": 99}]),        # 99 = Haiku never decides on this action
    ("ask_model_at", [{"disable_account": 99}]),
    ("ask_model_at", [{"isolate_host": 99}]),
    ("ask_model_at", [{"kill_process": 99}]),
    ("ask_model_at", [{"disable_account": 99, "isolate_host": 99, "kill_process": 99}]),   # Haiku decides only on addresses
    ("max_isolations", [1, 2]),
]


# ---------- check ----------
def cmd_check(args):
    c = ch.load(args.challenge)
    b, ticks = c["budget"], ch.model_ticks(c)
    allowed = [a for a, v in c["actions"].items() if v["allowed"]]
    print(f"{args.challenge}: the file is complete.")
    print(f"- Haiku's answer is expected to take {ticks} tick(s) of the game.")
    print(f"- Allowed actions: {', '.join(allowed)}. Evidence: {', '.join(c['log_kinds'])}.")
    print(f"- Money: about {int(b['usd_total'] / (b['usd_per_attacker_game'] + 10 * b['usd_per_haiku_call']))} games, "
          "almost all of it spent by the attacker.")
    print({"code_and_haiku": "- Code acts by itself on clear cases. Haiku decides the unclear ones.",
           "haiku_first": "- Haiku decides every case. Code acts on a clear one only if no answer came in time.",
           "haiku_only": "- Nothing happens without Haiku. If it is down, nobody defends."}[c["who_may_act"]])


# ---------- tune ----------
def _score(job):
    """Average of two worlds: no model at all, and a model that errs as challenge.json says.
    The model can fail in the middle of a round, so a good setting has to do well in both."""
    changes, challenge, seeds = job
    s = ch.settings_for(challenge, changes)
    return [bench.overall(bench.run(bench.ours(s, challenge, error), challenge, seeds=seeds), challenge)
            for error in ((rates(challenge),) * 2 if challenge["who_may_act"] == "haiku_only" else (None, rates(challenge)))]


def rates(c):
    """Per action if `games --save` measured it, because Haiku's errors differ a lot between actions."""
    average = c["haiku"]["acts_on_innocent"], c["haiku"]["misses_attack"]
    by_action = c["haiku"].get("by_action")
    return {a: by_action.get(a, average) for a in c["actions"]} if by_action else average


def merged(changes, key, value):
    out = json.loads(json.dumps(changes))
    if isinstance(value, dict):
        out.setdefault(key, {}).update(value)
    else:
        out[key] = value
    return out


def pick(challenge, pool, say=print):
    """Try every knob alone, keep the best one, and repeat until nothing helps."""
    chosen, best = {}, statistics.mean(_score(({}, challenge, TUNE_SEEDS)))
    say(f"Default settings score {best:.1f}")
    for round_number in range(8):
        options = [(key, v) for key, values in KNOBS for v in values if merged(chosen, key, v) != chosen]
        jobs = [(merged(chosen, key, v), challenge, TUNE_SEEDS) for key, v in options]
        gains = sorted(((statistics.mean(r) - best, key, v) for r, (key, v) in zip(pool.map(_score, jobs, 1), options)),
                       key=lambda g: -g[0])
        if round_number == 0:
            say("What to change first (gain in points when changed alone):")
            for gain, key, v in gains[:4] + gains[-2:]:
                say(f"  {gain:+6.1f}  {key} = {v}")
        for gain, key, v in gains[:3]:
            if gain < MIN_GAIN:
                return chosen
            new = merged(chosen, key, v)         # luck on the first games is common: ask a second set of games too
            old_mean, new_mean = map(statistics.mean, pool.map(_score, [(chosen, challenge, CONFIRM_SEEDS), (new, challenge, CONFIRM_SEEDS)]))
            if new_mean >= old_mean + MIN_GAIN:
                chosen, best = new, best + gain
                say(f"Keep {key} = {v}: {best:.1f}")
                break
            say(f"Drop {key} = {v}: it helped by {gain:.1f}, but by {new_mean - old_mean:.1f} on other games")
        else:
            return chosen
    return chosen


def cmd_tune(args):
    c = ch.load(args.challenge)
    with Pool() as pool:
        chosen = pick(c, pool)
        before, after = pool.map(_score, [({}, c, CHECK_SEEDS), (chosen, c, CHECK_SEEDS)])
        print("\nOn games that were not used for picking (no model / with the model):")
        print(f"  default  {before[0]:6.1f} / {before[1]:.1f}\n  picked   {after[0]:6.1f} / {after[1]:.1f}")
        if statistics.mean(after) < statistics.mean(before) + MIN_GAIN:
            chosen = {}
            print("The picked settings did not hold up on new games, so the defaults stay.")
        print("\nWith Haiku, compared with code alone, in points, by how long an answer takes and how often it acts on something innocent:")
        waits, errors = (1, 2, 3, 6), (0.02, 0.1, 0.3)
        jobs = [(chosen, c, None, None)] + [(chosen, c, (e, 0.2), w) for e in errors for w in waits]
        alone, *rest = pool.map(_with_model, jobs)
        print("  answer takes" + "".join(f"{w:>5} ticks" for w in waits))
        for i, e in enumerate(errors):
            row = rest[i * len(waits):(i + 1) * len(waits)]
            print(f"  {e:>4.0%} wrong  " + "".join(f"{r - alone:>+11.1f}" for r in row))
    path = ch.FOLDER / args.challenge / "settings.json"
    path.write_text(json.dumps(chosen, indent=1) + "\n", encoding="utf-8")
    print(f"\nSaved to {path.relative_to(REPO)}: {chosen or 'the defaults'}")
    off = [a for a, n in chosen.get("ask_model_at", {}).items() if n == 99 and c["actions"][a]["allowed"]]
    if off:
        print(f"Haiku is not asked about: {', '.join(off)}. With the error rates in challenge.json it costs more there than it adds.\n"
              "If those rates are guesses, run `measure --save` and tune again. If the rules demand that Haiku takes part, "
              "check that something is left for it.")


def _with_model(job):
    changes, c, error, ticks = job
    s = ch.settings_for(c, changes)
    return bench.overall(bench.run(bench.ours(s, c, error, ticks), c, seeds=CHECK_SEEDS), c)


# ---------- measure ----------
def verdicts(answers, cases, challenge, timed=True):
    """[(passed, what we checked, result, what to do if it failed)]. timed=False leaves out the delay,
    for calls that did not go straight to the API."""
    n = len(answers)
    clean = [a for a in answers if a["decision"] != "none"]
    seconds = sorted(a["seconds"] for a in answers)
    limit = challenge["haiku"]["answer_seconds"]
    in_time = sum(s <= limit for s in seconds) / n
    refused, cut = (sum(a["why"] == w for a in answers) for w in ("refused", "cut off"))
    other = n - len(clean) - refused - cut
    innocent, missed = error_rates(answers, cases)
    p90 = seconds[max(0, math.ceil(0.9 * n) - 1)]
    problems = sorted({a["why"] for a in answers if a["why"] not in ("", "refused", "cut off")})
    delay = [
        (in_time >= 0.9, "delay", f"middle {statistics.median(seconds):.1f}s, 9 of 10 within {p90:.1f}s, we assumed {limit}s",
         "run again with --save, then tune. Then try --forced"),
    ] if timed else []
    return delay + [
        (refused / n <= 0.05, "refusals", f"{refused} of {n}",
         "find the refused cases in the runs/ file and make the wording in prompt.md calmer"),
        (cut / n <= 0.05, "cut-off answers", f"{cut} of {n}", "raise max_tokens in haiku.py"),
        (other == 0, "errors", f"{other} of {n}" + "".join(f"; {w}" for w in problems[:2]),
         "read the error: a wrong key, no credit, or a parameter the API does not accept"),
        (innocent is not None and innocent <= 0.10, "acts on innocent", said(innocent, "innocent"),
         "read the mistakes below, change ONE sentence in prompt.md, run again. This is the error that costs most"),
        (missed is not None and missed <= 0.40, "misses attacks", said(missed, "attack"),
         "same. A miss costs less: the case comes back with the next sign"),
    ]


def error_rates(answers, cases):
    """(acts on innocent, waits on attack), out of the clean answers of each kind."""
    pairs = [(c["right"], a["decision"]) for a, c in zip(answers, cases) if a["decision"] != "none"]

    def rate(right):
        mine = [decision for r, decision in pairs if r == right]
        return sum(d != right for d in mine) / len(mine) if mine else None
    return rate("wait"), rate("act")


def said(rate, kind):
    return "no usable answers" if rate is None else f"{rate:.0%} of the {kind} cases"


class FakeClient:
    """For trying the commands without a key. In "measure" it knows the answers and errs a little,
    so its PASS says nothing about Haiku."""

    def __init__(self, mode, cases=()):
        self.mode, self.messages = mode, self
        self.right = {c["text"]: c["right"] for c in cases}

    def create(self, **kw):
        class Box:
            def __init__(self, **k):
                self.__dict__.update(k)
        time.sleep(0.3 if self.mode == "slow" else 0.01)
        usage = Box(input_tokens=900, output_tokens=150)
        if self.mode in ("refusal", "max_tokens"):
            return Box(content=[], stop_reason=self.mode, usage=usage)
        text = kw["messages"][0]["content"]
        decision = "wait" if len(text) % 9 == 0 else self.right.get(text, "wait")
        block = Box(type="tool_use", name="decide", input={"decision": decision, "evidence": "pretend answer"})
        return Box(content=[block], stop_reason="tool_use", usage=usage)


def need_key(args):
    if args.fake:
        return
    if args.via == "claude-code":
        if args.forced:
            raise SystemExit("--forced works only through the API.")
        if not shutil.which("claude"):
            raise SystemExit("There is no `claude` command here. Install Claude Code and sign in, or use --via api.")
        return
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Set ANTHROPIC_API_KEY in this terminal first. Never write it into a file in this repo.\n"
                         "No key? --via claude-code asks the same model through your Claude account.")


def real_client(args, patience=15):
    """patience: seconds before a call is given up, if --timeout was not given."""
    make = haiku.ClaudeCodeClient if args.via == "claude-code" else haiku.make_client
    return make(args.timeout or patience)


def p90_of(seconds):
    return sorted(seconds)[max(0, math.ceil(0.9 * len(seconds)) - 1)]


def say_claude_code_delay(answers):
    seconds = [a["seconds"] for a in answers]
    inner = [a["model_seconds"] for a in answers if "model_seconds" in a]
    print(f"\nNOT a measurement of Haiku's speed in the event, because these calls went through Claude Code:"
          f"\n  whole call, with starting the program   middle {statistics.median(seconds):.1f}s, 9 of 10 within {p90_of(seconds):.1f}s")
    if inner:
        print(f"  the model call inside it                middle {statistics.median(inner):.1f}s, 9 of 10 within {p90_of(inner):.1f}s")


def cmd_measure(args):
    c = ch.load(args.challenge)
    need_key(args)
    file = Path(args.cases) if args.cases else exam.FILE
    cases = json.loads(file.read_text(encoding="utf-8"))[args.group]
    cases = [x for x in cases if x["right"] in ("act", "wait")]      # skip real cases nobody labelled yet
    if not cases:
        raise SystemExit(f'No case in {file} has "right": "act" or "wait" yet. Fill it in first.')
    cases = (cases[:args.calls] if args.calls else cases) * args.repeat
    through_cc = args.via == "claude-code" and not args.fake
    price = ("Through Claude Code, on your Claude account." if through_cc
             else f"Expected cost: about ${len(cases) * c['budget']['usd_per_haiku_call']:.3f}")
    print(f"{len(cases)} calls to {haiku.MODEL}, effort {args.effort}{', forced' if args.forced else ''}. {price}")
    client = FakeClient(args.fake, cases) if args.fake else real_client(args, 60 if through_cc else 15)
    system = haiku.system_prompt(c)
    with ThreadPoolExecutor(max_workers=3) as pool:       # like the agent: a few questions at a time
        answers = list(pool.map(lambda x: haiku.ask_once(client, system, x["text"], args.effort, args.forced), cases))
    results = verdicts(answers, cases, c, timed=not through_cc)
    print()
    for passed, what, result, todo in results:
        print(f"{'PASS' if passed else 'FAIL'}  {what:<16} {result}" + ("" if passed else f"\n      -> {todo}"))
    if through_cc:
        say_claude_code_delay(answers)
    clean = [(x, a) for x, a in zip(cases, answers) if a["decision"] != "none"]
    if clean:
        print(f"\nRight decisions: {sum(a['decision'] == x['right'] for x, a in clean) / len(clean):.0%}. "
              f"A fixed rule gets {exam.best_fixed_rule(cases):.0%}, a coin 50%.")
    wrong = [(x, a) for x, a in zip(cases, answers) if a["decision"] not in ("none", x["right"])]
    if wrong:
        print("\nMistakes (what it should have said, what the code noticed, what Haiku said settled it):")
        for x, a in wrong[:8]:
            print(f"- should {x['right']}: {x['action']}, {', '.join(x['signs'])}. Haiku: {a['evidence']}")
    RUNS.mkdir(exist_ok=True)
    out = RUNS / f"measure-{int(time.time())}.json"
    out.write_text(json.dumps([{**x, "answer": a} for x, a in zip(cases, answers)], ensure_ascii=False, indent=1), encoding="utf-8")
    spent = f"${haiku.cost(answers):.4f}"
    print(f"\n{f'On the API this would cost about {spent}' if through_cc else f'Real cost: {spent}'}. "
          f"Every question and answer: {out.relative_to(REPO)}")
    if args.save and not args.fake and None not in error_rates(answers, cases):
        innocent, missed = error_rates(answers, cases)
        speed = {} if through_cc else {"answer_seconds": p90_of([a["seconds"] for a in answers])}
        ch.save_haiku(args.challenge, {**speed, "by_action": {}, "acts_on_innocent": round(innocent, 2), "misses_attack": round(missed, 2)})
        print("Saved the measured numbers into challenge.json. Now run tune again.")
        if through_cc:
            print("Only the error rates. answer_seconds is still a guess, until you measure with a key.")
    if args.fake:
        print("This was a pretend model. No call was made, no money was spent, and nothing was saved to challenge.json.")
    print("RESULT: " + ("PASS. Haiku can take the slow lane." if all(r[0] for r in results)
                        else "FAIL. Fix the first FAIL above, then run again. Until then play with --brain code.\n"
                             "This exam covers every action. If Haiku decides only on some of them (settings.json), `games` is the test that counts."))


# ---------- games ----------
GAME_SEEDS = {"tune": 300, "check": 8000}      # change prompt.md on "tune" games, confirm once on "check" games


def sample_games(group, per_kind):
    """The same games every time: per_kind from each kind of arena, spread over the attackers."""
    if group == "heldout":                     # four organisations written by another session (heldout/arenas.py)
        from heldout.arenas import HOLDOUT2
        return [(name, name, lambda quiet=False, cls=cls, s=s: cls(s, quiet=quiet))
                for name, cls in HOLDOUT2.items() for s in range(per_kind)]
    out = []
    for kind in arenas.KINDS:
        every = list(arenas.games(kind, range(GAME_SEEDS[group], GAME_SEEDS[group] + per_kind)))
        step = len(every) / per_kind
        out += [(kind, *every[int(i * step) + i % max(1, int(step))]) for i in range(per_kind)]
    return out


def cmd_games(args):
    """Whole games with the real model, next to the same games with code alone. This is the number that counts:
    in the exam half of the cases are attacks, and in a game most of them are not."""
    c = ch.load(args.challenge)
    need_key(args)
    if args.who:
        c["who_may_act"] = args.who
    settings, code = (f(ch.load_settings(args.challenge)) for f in (lambda s: {**s, "who_may_act": c["who_may_act"]}, ch.code_alone))
    if args.ahead:
        settings["approve_ahead"] = True
    if args.ask:
        settings["ask_model_at"] = {a: 1 if a in args.ask or "all" in args.ask else 99 for a in settings["ask_model_at"]}
    ticks = args.answer_ticks or ch.model_ticks(c)
    client = FakeClient(args.fake) if args.fake else real_client(args, 60)
    games = sample_games(args.group, args.per_kind)
    kinds = list(dict.fromkeys(g[0] for g in games))
    recorded = c["can_record_ordinary_work"] and not args.no_recording
    print(f"{len(games)} games, an answer arrives after {ticks} tick(s), {c['who_may_act']}, unclear cases asked about: "
          + (", ".join(a for a, n in settings["ask_model_at"].items() if n < 99) or "nothing"))

    def one(game):
        kind, attacker, make = game
        judges = []

        def with_haiku(adapter, sim, recording):
            judges.append(haiku.ScheduledJudge(client, c, sim, ticks, args.effort, args.forced))
            return Defender(adapter, settings, judges[0], recording=recording)
        return kind, attacker, bench.play(make, bench.ours(code, c), c, recorded), bench.play(make, with_haiku, c, recorded), judges[0].asked

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(one, games))
    print(f"\n{'':<22}{'score':>7}{'stopped':>9}{'wrong/game':>12}  " + "".join(f"{k:>10}" for k in kinds))
    for name, i in (("code only", 2), ("with the real Haiku", 3)):
        by_kind = {k: statistics.mean(r[i]["score"] for r in rows if r[0] == k) for k in kinds}
        print(f"{name:<22}{statistics.mean(by_kind.values()):>7.1f}{100 * statistics.mean(r[i]['stopped'] for r in rows):>8.0f}%"
              f"{statistics.mean(r[i]['wrong'] for r in rows):>12.2f}  " + "".join(f"{v:>10.1f}" for v in by_kind.values()))
    gains = [r[3]["score"] - r[2]["score"] for r in rows]
    spread = statistics.stdev(gains) / math.sqrt(len(gains)) if len(gains) > 1 else 0
    print(f"Haiku adds {statistics.mean(gains):+.1f} per game, give or take {2 * spread:.1f}. "
          f"Better in {sum(g > 0.5 for g in gains)} games, worse in {sum(g < -0.5 for g in gains)}.")
    asked = [q for r in rows for q in r[4]]
    print(f"\n{len(asked)} questions, {sum(q['answer']['decision'] == 'none' for q in asked)} without a usable answer:")
    by_action = {}
    for action in sorted({q["action"] for q in asked}):
        mine = [q for q in asked if q["action"] == action and q["answer"]["decision"] != "none"]
        innocent, attack = ([q["answer"]["decision"] == "act" for q in mine if q["right"] == r] for r in ("wait", "act"))
        print(f"  {action:<16} acted on {sum(innocent)} of {len(innocent)} innocent, and on {sum(attack)} of {len(attack)} attacks")
        later = [q["right"] for q in mine if q["answer"]["decision"] == "next_sign"]
        if later:
            print(f"  {'':<16} \"act if another sign appears\" on {later.count('wait')} innocent and {later.count('act')} attacks")
        by_action[action] = [round((sum(innocent) + 1) / (len(innocent) + 2), 2),      # +1 and +2: a few cases never prove "always"
                             round((len(attack) - sum(attack) + 1) / (len(attack) + 2), 2)]
    RUNS.mkdir(exist_ok=True)
    out = RUNS / f"games-{int(time.time())}.json"
    out.write_text(json.dumps({"tune": asked, "games": [r[:4] for r in rows]}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Every question and answer: {out.relative_to(REPO)}")
    innocent, missed = error_rates([q["answer"] for q in asked], asked)
    if args.save and not args.fake and None not in (innocent, missed):
        ch.save_haiku(args.challenge, {"acts_on_innocent": round(innocent, 2), "misses_attack": round(missed, 2), "by_action": by_action})
        print("Saved the error rates, for each action, into challenge.json. Now run tune again.")


# ---------- play and live ----------
def make_judge(args, c):
    alone = c["who_may_act"] == "haiku_only"
    if args.brain != "haiku" and alone and args.command == "live":
        raise SystemExit('This challenge says "who_may_act": "haiku_only", so use --brain haiku.')
    if args.brain == "code":
        return None
    need_key(args)
    client = FakeClient(args.fake) if args.fake else real_client(args, 8 if alone and args.via == "api" else 15)
    return haiku.HaikuJudge(client, c, args.effort, args.forced, args.max_usd or (2.0 if alone else 0.25))


def settings_of(args):
    s = ch.load_settings(args.challenge)
    if args.brain != "haiku":                # in `play` only. `live` refuses this under haiku_only
        s = ch.code_alone(s)
    if args.brain == "advice":               # ask about everything unclear, act on nothing it says: free practice for the prompt
        s["ask_model_at"], s["model_only_advises"] = dict.fromkeys(s["ask_model_at"], 1), True
    return s


def new_log(prefix):
    RUNS.mkdir(exist_ok=True)
    return RUNS / f"{prefix}-{time.strftime('%d-%H%M%S')}-{os.getpid()}.jsonl"


def finish(judge, defender, log):
    for d in defender.decisions:
        print(f"  tick {d['tick']}: {d['action']} {d['target']}  ({d['reason']})")
    if judge:
        judge.close()
        good = sum(a["decision"] != "none" for a in judge.answers)
        print(f"Haiku: {len(judge.answers)} answers, {good} usable, ${haiku.cost(judge.answers):.4f}")
        questions = log.with_suffix(".questions.json")
        questions.write_text(json.dumps(judge.as_exam(), ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"questions: {questions.relative_to(REPO)}")
    print(f"log: {log.relative_to(REPO)}")


def cmd_play(args):
    """A practice game on a real clock: ticks pass while Haiku thinks, like in the event."""
    from shared.debrief.debrief import debrief
    c, settings = ch.load(args.challenge), settings_of(args)
    if args.arena in arenas.RICH:
        cls, kw = arenas.RICH[args.arena], {"seed": args.seed}
    else:
        cls = arenas.CLASSES[args.arena]
        kw = {"seed": args.seed, "attacker": args.attacker, "busy": args.busy, "noise": 3.0 if args.busy else 1.0}
    sim = cls(**kw)
    ordinary = [] if args.no_recording else arenas.recording(lambda quiet: arenas.an_ordinary_day(cls, kw))
    adapter, judge, log = bench.GameAdapter(sim, c), make_judge(args, c), new_log("play")
    defender = Defender(adapter, settings, judge, log, ordinary)
    defender.file.usual()                                 # count the ordinary day now, not during the first question
    tick = args.tick_seconds if args.tick_seconds is not None else c["clock"]["tick_seconds"]

    def turn(s):
        defender(s)
        time.sleep(tick)
    result = sim.run(turn)
    print(f"{'STOPPED' if result.stopped else 'MISSED'} at stage {result.stage_reached}, tick {result.ticks}. "
          f"Wrong actions: {len(adapter.wrong)}. Score: {ch.score(result, adapter.wrong, c):.0f}")
    finish(judge, defender, log)
    if args.arena in arenas.RICH:
        print("(The Hebrew explanation knows only the arenas practice, hard and varied.)")
        return
    print()
    print(debrief({"result": {**result.__dict__, "score": result.score, "score_no_penalty": result.score_no_penalty},
                   "truth": sim.truth(), "decisions": defender.decisions}))


def read_recording(paths):
    """Recorded events, one JSON object per line, from any number of files."""
    out = []
    for path in paths:
        if not Path(path).exists():
            raise SystemExit(f"No file {path}. Make it with `record`, or run without --recording.")
        out += [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]
    return out


def connect(spec):
    from shared.connect.smoke_test import load
    if not os.environ.get("ARENA_URL"):
        raise SystemExit("Set the arena's address and token in this terminal first:\n"
                         "export ARENA_URL=http://... ARENA_TOKEN=...")
    return load(spec)


def keep_events(adapter, path):
    """Also write every event the agent reads to a file, to learn from after the round."""
    original = adapter.fetch_logs

    def fetch_logs(since):
        new = original(since)
        with open(path, "a", encoding="utf-8") as f:
            f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in new)
        return new
    adapter.fetch_logs = fetch_logs


def cmd_record(args):
    """Watch without acting, and save the events. Best while nobody attacks: this becomes "normal"."""
    adapter, seen, events, start = connect(args.adapter), 0, [], time.monotonic()
    while time.monotonic() - start < args.seconds:
        events += adapter.fetch_logs(since=seen + 1)
        seen = adapter.now()
        if hasattr(adapter, "status") and adapter.status().get("state", "running") != "running":
            break
        time.sleep(args.every)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")
    print(f"Saved {len(events)} events to {out}. If an attack was running, cut the file before its first sign.")


def cmd_live(args):
    """Against a running arena, through an adapter (see shared/connect/CONNECT.md)."""
    c, settings = ch.load(args.challenge), settings_of(args)
    ordinary, adapter = read_recording(args.recording), connect(args.adapter)
    judge, log = make_judge(args, c), new_log("live")
    events_file = log.with_suffix(".events.jsonl")
    keep_events(adapter, events_file)
    if not ordinary:
        print("No recording of ordinary work. The agent is much weaker this way: see `record`.")
    defender = Defender(adapter, settings, judge, log, ordinary)
    defender.file.usual()                                 # count the ordinary day now, not during the first question
    start, slowest, problems, turns = time.monotonic(), 0.0, 0, 0
    while time.monotonic() - start < args.max_seconds:
        begin = time.monotonic()
        try:
            defender()
            turns += 1
            state = adapter.status() if hasattr(adapter, "status") else {"state": "running"}
        except Exception as err:                          # one bad answer from the arena must not end the defence
            if not turns:
                raise SystemExit(f"The first turn failed, so nothing is being defended: {err!r:.300}\nCheck the address and the token, then run smoke_test.")
            problems += 1
            state = {"state": "running"}
            if problems <= 3:
                print("problem, going on:", repr(err)[:200])
        slowest = max(slowest, time.monotonic() - begin)
        if state.get("state") != "running":
            print("finished:", state)
            break
        time.sleep(args.every)
    print(f"slowest turn {slowest:.2f}s, problems {problems}\nevents: {events_file.relative_to(REPO)}")
    finish(judge, defender, log)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    parsers = {name: sub.add_parser(name) for name in ("check", "tune", "measure", "games", "play", "record", "live")}
    for q in parsers.values():
        q.add_argument("--challenge", default="default")
    for name in ("measure", "games", "play", "live"):
        q = parsers[name]
        q.add_argument("--effort", default="low", choices=["low", "medium", "high"])
        q.add_argument("--forced", action="store_true", help="Haiku answers at once, without thinking")
        q.add_argument("--timeout", type=float, help="seconds before a call is given up. 15, or 60 for measure through Claude Code")
        q.add_argument("--via", choices=["api", "claude-code"], default="api",
                       help="claude-code: ask through `claude -p`, on your Claude account and without a key. Slower, so not a speed test")
        q.add_argument("--fake", choices=["ok", "slow", "refusal", "max_tokens"], help="no key, no cost: a pretend model")
    for name in ("play", "live"):
        q = parsers[name]
        q.add_argument("--brain", choices=["code", "haiku", "advice"], default="code" if name == "play" else "haiku",
                       help="advice: Haiku is asked about every unclear case, and its answers are written down but not acted on")
        q.add_argument("--max-usd", type=float, help="stop asking Haiku after this much, per game (0.25, or 2 when nothing happens without it)")
    m = parsers["measure"]
    m.add_argument("--calls", type=int, default=20, help="0 = the whole group")
    m.add_argument("--group", default="tune", choices=["tune", "check", "lies"])
    m.add_argument("--save", action="store_true", help="write the measured delay and error rates into challenge.json")
    m.add_argument("--repeat", type=int, default=1)
    m.add_argument("--cases", help="another exam file, for example private/exam.json made from real logs")
    w = parsers["games"]
    w.add_argument("--group", default="tune", choices=[*GAME_SEEDS, "heldout"])
    w.add_argument("--no-recording", action="store_true", help="as if we could not record an ordinary day")
    w.add_argument("--per-kind", type=int, default=12, help="games from each of the five kinds of arena")
    w.add_argument("--answer-ticks", type=int, help="ticks until an answer arrives. Default: from challenge.json")
    w.add_argument("--ask", nargs="+", choices=["all", *st.DEFAULTS["ask_model_at"]], metavar="ACTION",
                   help="which actions Haiku decides on, or all. Default: from settings.json")
    w.add_argument("--ahead", action="store_true", help='Haiku may answer "act if another sign appears" (approve_ahead in settings.py)')
    w.add_argument("--who", choices=ch.WHO, help="who may act, instead of what challenge.json says")
    w.add_argument("--save", action="store_true", help="write the error rates into challenge.json, for tune. Use with --ask all")
    w.add_argument("--workers", type=int, default=6)
    g = parsers["play"]
    g.add_argument("--arena", choices=["practice", "hard", "varied", *arenas.RICH], default="varied")
    g.add_argument("--no-recording", action="store_true")
    g.add_argument("--attacker", choices=arenas.ATTACKERS, default="slow")
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--busy", action="store_true")
    g.add_argument("--tick-seconds", type=float)
    r, v = parsers["record"], parsers["live"]
    for q in (r, v):
        q.add_argument("--adapter", required=True, help="module:Class")
        q.add_argument("--every", type=float, default=0.25, help="seconds between turns")
    r.add_argument("--seconds", type=float, default=300)
    r.add_argument("--out", default="private/ordinary.jsonl", help="git ignores private/")
    v.add_argument("--recording", nargs="*", default=[], help="files made by `record`")
    v.add_argument("--max-seconds", type=float, default=1200)
    args = p.parse_args()
    {"check": cmd_check, "tune": cmd_tune, "measure": cmd_measure, "games": cmd_games, "play": cmd_play, "record": cmd_record, "live": cmd_live}[args.command](args)


if __name__ == "__main__":
    main()
