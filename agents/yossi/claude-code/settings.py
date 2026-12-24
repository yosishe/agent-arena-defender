"""Every knob of the agent in one place. pipeline.py picks values for a given challenge.

Points: each sign in a case file is worth 1 point.
A case with `act_at` points is clear and code acts at once. Below that, Haiku is asked.
"""
import copy

DEFAULTS = {
    "memory_ticks": 24,          # how long a sign stays in the case file
    "learn_ticks": 20,           # without a recording of ordinary work, the first ticks serve as one
    "act_at": {"block_ip": 2, "disable_account": 2, "isolate_host": 2, "kill_process": 2},
    # Cases with this many points, but below act_at, go to Haiku. 99 = Haiku never decides on this action.
    "ask_model_at": {"block_ip": 1, "disable_account": 1, "isolate_host": 1, "kill_process": 1},
    "max_actions_per_tick": 3,
    "max_isolations": 99,
    # code_and_haiku: code acts at once on clear cases, Haiku decides the unclear ones.
    # haiku_first:    Haiku decides everything, and code acts on a clear case only if no answer came in time.
    # haiku_only:     no action without Haiku. For organizers who insist on it.
    "who_may_act": "code_and_haiku",
    # haiku_only: Haiku may also answer "next_sign" on a case with one sign: carry it out if another sign appears.
    # Then its answer is ready before the case is clear. Off, until the organizers say that this counts as Haiku's decision.
    "approve_ahead": False,
    "model_only_advises": False,     # True: Haiku's answers are written down, and only code acts
    "clear_deadline_ticks": 3,       # haiku_first: how long code waits for an answer
    "big_transfer_bytes": 20_000_000,
    # These three are facts about the network. They come from challenge.json.
    "office_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    "never_touch": [],               # names or addresses the agent must never act on, for example the log server
    "known_programs": [],
}


def make(**changes):
    """A full settings dict: the defaults with some values replaced."""
    s = copy.deepcopy(DEFAULTS)
    for key, value in changes.items():
        if key not in s:
            raise KeyError(f"unknown setting {key!r}. Known: {sorted(s)}")
        if isinstance(s[key], dict):
            s[key].update(value)
        else:
            s[key] = value
    return s
