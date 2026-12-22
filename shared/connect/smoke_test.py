"""Check any adapter against the contract the agent relies on, before trusting it.

    python3 -m shared.connect.smoke_test --adapter shared.connect.practice.solution_adapter:RangeAdapter

The adapter class is built with ARENA_URL and ARENA_TOKEN from the environment.
It never sends an action unless you pass --try-action, because in a scored round
a test action can cost points.
"""
import argparse
import importlib
import os
import time

KINDS = {
    "auth": {"user", "host", "src_ip", "success"},
    "conn": {"src_ip", "dst_host", "port"},
    "proc": {"host", "user", "name"},
    "transfer": {"host", "dst_ip", "bytes"},
    "group_change": {"user", "group", "host"},
}
OUR_ACTIONS = {"block_ip", "isolate_host", "disable_account", "kill_process"}


def load(spec):
    module, cls = spec.split(":")
    return getattr(importlib.import_module(module), cls)(os.environ.get("ARENA_URL", ""), os.environ.get("ARENA_TOKEN", ""))


def check(adapter, wait=1.5, try_action=None):
    problems = []
    t0 = adapter.now()
    if not isinstance(t0, int) or t0 < 0:
        problems.append(f"now() should return a whole number of ticks, got {t0!r}")
    actions = adapter.list_actions()
    unknown = set(actions) - OUR_ACTIONS
    if unknown:
        problems.append(f"list_actions() returned names the agent does not know: {sorted(unknown)}. "
                        "Map them to ours in the adapter, or add them to TAKE_ACTION_TOOL in agent.py.")
    first = adapter.fetch_logs(since=0)
    time.sleep(wait)
    second = adapter.fetch_logs(since=0)
    if adapter.now() < t0:
        problems.append("now() went backwards")
    seen = set()
    no_id = False
    for e in first + second:
        k = e.get("kind")
        if k not in KINDS:
            problems.append(f"unknown kind {k!r} in {e}")
            continue
        missing = KINDS[k] - set(e)
        if missing:
            problems.append(f"{k} event is missing {sorted(missing)}: {e}")
        if not isinstance(e.get("tick"), int):
            problems.append(f"tick should be a whole number: {e}")
        if "id" in e:   # the API's own record id: two real events can look identical otherwise
            if e["id"] in seen:
                problems.append(f"the same event came back twice (fetch_logs must return each event once): {e}")
            seen.add(e["id"])
        else:
            no_id = True
    if no_id:
        print("note: events have no 'id', so repeats can't be checked. Carry the API's record id as 'id'.")
    if not first and not second:
        problems.append("no events at all after waiting. Is the clock running, and is the cursor right?")
    if try_action:
        action, target = try_action
        result = adapter.do_action(action, target)
        if not isinstance(result, dict) or not result.get("ok", result.get("accepted")):
            problems.append(f"do_action did not report success: {result}")
    counts = {}
    for e in first + second:
        counts[e.get("kind")] = counts.get(e.get("kind"), 0) + 1
    return problems, counts


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--adapter", required=True, help="module:Class, for example shared.connect.practice.solution_adapter:RangeAdapter")
    p.add_argument("--try-action", nargs=2, metavar=("ACTION", "TARGET"),
                   help="also send one action. Only in practice, never in a scored round")
    args = p.parse_args()
    problems, counts = check(load(args.adapter), try_action=args.try_action)
    print("events by kind:", counts)
    if problems:
        print("PROBLEMS:")
        for x in problems:
            print(" -", x)
        raise SystemExit(1)
    print("OK: the adapter keeps the contract.")


if __name__ == "__main__":
    main()
