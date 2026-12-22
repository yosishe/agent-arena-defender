"""Run the defender in real time through any adapter, until the arena says it is over.

    python3 -m shared.connect.run_live --adapter shared.connect.practice.solution_adapter:RangeAdapter

The adapter class is built with ARENA_URL and ARENA_TOKEN from the environment.
If it has a status() method, the run stops when status()["state"] is not "running".
"""
import argparse
import time

from shared.connect.smoke_test import load
from shared.defender.agent import Defender


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--adapter", required=True)
    p.add_argument("--brain", choices=["rules", "haiku"], default="rules")
    p.add_argument("--prompt", help="prompt version; defaults to the agent's own")
    p.add_argument("--every", type=float, default=0.25, help="seconds between agent turns")
    p.add_argument("--max-seconds", type=float, default=120)
    args = p.parse_args()
    adapter = load(args.adapter)
    defender = Defender(adapter, brain=args.brain, **({"prompt_version": args.prompt} if args.prompt else {}))
    start = time.time()
    while time.time() - start < args.max_seconds:
        defender()
        status = adapter.status() if hasattr(adapter, "status") else {"state": "running"}
        if status.get("state") != "running":
            print("finished:", status)
            break
        time.sleep(args.every)
    for line in defender.memory:
        print(" ", line)


if __name__ == "__main__":
    main()
