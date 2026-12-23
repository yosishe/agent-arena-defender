# Our range agent (candidate for one live run)

One file, Python 3.9, standard library, `claude-haiku-5-5`. Built for the event range, separate from Roi's agent in PR 17.

**Status:** never ran against the real range or the real Haiku. Offline only, on made-up scenarios: 23 of 25 evicted. Roi's version 6 gets 18 of 25
on the same scenarios, and equals ours in the normal ones. Roi's version is proven live, so it stays the base.

**What it adds, to be moved into the shared agent if the live run confirms it:**
- A limited toolkit (403 on isolate, kill or disable): goes on with block, sinkhole, startup entries and password resets.
- Haiku silent, broken or approving nothing: strong cases are still handled in code.
- Slow or failing range calls: reading, deciding and acting do not wait for each other.
- The extra connection on the machine page as a sign, for steps that leave almost no log lines.

**Known gaps:** loses when the attacker survives the first cleaning of a server.

**Run it like Roi's:** `AGENT=<path to this agent.py> python live.py runN` from `agents/roi/range-agent`.
