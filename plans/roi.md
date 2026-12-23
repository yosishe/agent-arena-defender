# Roi's plan

**In one line:** code finds what is new and rare, joins it into one case per foothold, Haiku orders the actions, and code
blocks the few orders that can only hurt.

Checked = seen in the kit or on the quiet range. Guess = to be tested on the first recorded attack.

## What the score tells us
- Evicting is worth 30 and loses 1 a tick. A foothold is gone when its C2 is cut, **or** its process is killed **and** its
  persistence removed, **or** the machine is isolated. A password reset alone never evicts.
- Precision is `effective / (effective + cost of wrong ones)`. A wrong block costs 0.2, a wrong isolation of a workstation 0.8.
  So block and remove early, isolate late.
- Isolating the DC loses all 20 availability points and is not an eviction.
- Resetting an admin before its password was dumped costs double.

## What to look for
1. **Persistence that few machines have.** Checked: on a quiet range all 31 machines have the same autoruns and tasks.
   Guess: the attacker's entry stands out as one on only a few machines.
2. **Rare program launches**: by parent, program and shape of the command, never by exact text.
3. **Password theft**: unusual access to lsass, dump files.
4. **Movement**: logons, services and tasks from a machine and account pair that never met before.
5. **C2**: an outside address or domain that is new, used by few machines, and tied to a suspicious process.

Checked decoys on a quiet range: Office starting PowerShell, `rundll32` and `WerFault` opening lsass, `lsass.dmp` crash
reports, `mshta` with a local file, admin logons over the network. None of these is enough alone.

## Few reads, still fast
- Every tick: all 31 host pages (0.2 each, about 6) and only log lines newer than the last look.
- Is a value new? Ask the range with `count_only` (0.1). No need to download 1.45 million lines.
- The attack may already be running when we start, so compare machines with each other, not only with our first look.
- Keep the budget formula in mind: 600 + 100 a tick. Checked: a page of 1,000 lines takes 2 to 5 seconds.

## Who decides
- **Haiku** orders every action, as Yosi decided. One short question per case, several at once.
- **Code** makes sure of: at least two linked signs of different kinds; the target appears in the evidence; never
  `shutdown_all`; never isolate the DC; no block of an inside address or of one many machines use; no admin reset without
  evidence of a dump on a machine where that admin was logged on.
- After an action, keep watching the same case until every leg of the foothold is closed.
- A failed call to Haiku or to the range must never stop the agent. The skeleton crashes there today, and it marks evidence as
  handled before Haiku answered.

## From our earlier work
- **Keep:** linked stories and parallel questions (PR 15), machine and account in one case (PR 13).
- **Drop:** recorded days, fake accounts, the many-file structure.
- **Change:** about half of the story agent's actions hit someone innocent. That is too many here.

## Biggest risk
We tune on what one attack looked like, and `stinger` looks different. So every rule is about behaviour, and we judge a change by
several runs and by the worst one.

## Test first
1. The agent in watch-only mode on a quiet range: it should order nothing.
2. The same during one full recorded attack: what it caught, when, and what a run costs.
3. Then let it act, and upload the first version that works.
