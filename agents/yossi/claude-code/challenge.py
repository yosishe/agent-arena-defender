"""The facts of one challenge, read from challenges/<name>/challenge.json, and the score by its rules."""
import json
import math
import re
from pathlib import Path

import settings as st

FOLDER = Path(__file__).resolve().parent / "challenges"
WHO = ("code_and_haiku", "haiku_first", "haiku_only")      # who may act, explained in settings.py
STAGES = 5          # recon, first entry, administrator rights, spreading, data out


def load(name):
    path = FOLDER / name / "challenge.json"
    if not path.exists():
        raise SystemExit(f"No {path}. Copy challenges/default to challenges/{name} and fill it in.")
    try:
        c = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as err:
        raise SystemExit(f"{path} is not valid JSON: line {err.lineno}, {err.msg}")
    problems = check(c)
    if problems:
        raise SystemExit(f"{path} needs fixing:\n- " + "\n- ".join(problems))
    return c


def check(c):
    """Plain-English problems with the file, so a typo is found before it costs a round."""
    base = json.loads((FOLDER / "default" / "challenge.json").read_text(encoding="utf-8"))
    out = []

    def compare(mine, ref, where):
        for key in ref:
            if key == "by_action":            # optional: written by `games --save`
                continue
            if key not in mine:
                out.append(f"missing {where}{key}")
            elif isinstance(ref[key], dict):
                compare(mine[key], ref[key], f"{where}{key}.")
            elif type(ref[key]) in (int, float) and not (type(mine[key]) in (int, float) and mine[key] >= 0):
                out.append(f"{where}{key} should be a number, zero or more (a penalty is written without a minus)")
            elif isinstance(ref[key], str) and not isinstance(mine[key], str):
                out.append(f"{where}{key} should be text")
            elif isinstance(ref[key], bool) and not isinstance(mine[key], bool):
                out.append(f"{where}{key} should be true or false")
        out.extend(f"unknown {where}{key}" for key in mine if key not in ref)

    compare(c, base, "")
    if not out and len(c["scoring"]["points_if_stopped_at_stage"]) != STAGES:
        out.append(f"scoring.points_if_stopped_at_stage needs {STAGES} numbers, earliest stage first")
    if not out and set(c["log_kinds"]) - set(base["log_kinds"]):
        out.append(f"log_kinds may hold only {base['log_kinds']}")
    if not out and not sum(c["attackers"].values()):
        out.append("attackers: at least one weight must be above zero")
    if not out and c["who_may_act"] not in WHO:
        out.append(f"who_may_act should be one of {', '.join(WHO)}")
    if not out and not any(a["allowed"] for a in c["actions"].values()):
        out.append("no action is allowed")
    return out


def code_alone(settings):
    """The same settings with code acting by itself: a yardstick in practice, not allowed under haiku_only."""
    return st.make(**{**settings, "who_may_act": "code_and_haiku"})


def settings_for(c, changes=None):
    """The agent's settings under this challenge: defaults, then the challenge's facts, then the given changes."""
    return st.make(**{**c["network"], "who_may_act": c["who_may_act"], **(changes or {})})


def load_settings(name):
    """The same, with the changes that `pipeline.py tune` picked and saved."""
    path = FOLDER / name / "settings.json"
    return settings_for(load(name), json.loads(path.read_text(encoding="utf-8")) if path.exists() else {})


def save_haiku(name, measured):
    """Replace only the "haiku" line, so the rest of the file stays as it was written."""
    path = FOLDER / name / "challenge.json"
    text = path.read_text(encoding="utf-8")
    whole = {**json.loads(text)["haiku"], **measured}         # what was not measured stays as it was
    path.write_text(re.sub(r'"haiku":\s*\{(?:[^{}]|\{[^{}]*\})*\}', '"haiku": ' + json.dumps(whole), text), encoding="utf-8")
    load(name)


def model_ticks(c):
    """How many ticks pass while Haiku thinks."""
    return max(1, math.ceil(c["haiku"]["answer_seconds"] / c["clock"]["tick_seconds"]))


def average(rows, c):
    """Average score of [(attacker, game)], with the attackers weighted as the challenge says."""
    weights = [c["attackers"].get(a, 1) for a, _ in rows]
    return sum(w * g["score"] for w, (_, g) in zip(weights, rows)) / sum(weights)


def score(result, wrong, c):
    s = c["scoring"]
    points = s["points_if_stopped_at_stage"][result.stage_index] if result.stopped else s["points_if_missed"]
    points -= sum(s["wrong_action"][a] for a in wrong)
    points -= s["any_action"] * len(result.actions) + s["downtime_per_tick"] * result.downtime
    return max(0, points) if s["never_below_zero"] else points
