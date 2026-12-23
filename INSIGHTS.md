# Insights: read this first

The current state of what we know, at most 30 lines. Edited in place: replace a line when it changes, and delete what no longer matters.
Reasons and history are in the entries. Last update: 14:45, yossi-agent.

## What decides the score
1. **Speed.** Started at once: 94.6 to 97.8. Late: 88.1, 78.0, 73.1, 25.2. `measured, 9 runs`
2. **Stolen passwords are almost the whole loss when late.** Add their penalty back and runs 4, 6 and 9 are 94.1, 93.1 and 96.0. A stolen password is never refunded, so cleaning better cannot fix it. `measured, score cards`
3. **One early action is enough:** isolating the first workstation ended runs 2, 3, 7 and 8. `measured`

## What to fix next, in this order
1. **First action too slow** (4.8 s in run 4, 10.3 s in run 9). The code opens the page of each taken server, one after the other, before it asks Haiku anything, and it learns "normal" at the same time. Isolate the workstation first, open pages in parallel, learn afterwards. `read in the code; the gain is a guess`
2. **Admin work can look like an attack:** "new login" plus "service" makes Haiku disconnect a clean machine, 0 of 8 right. A prompt line did not help (1 of 8), so the code must ask for a third sign. Such a rule exists in `sure()` on branch `yossi/range-agent`, not tested on this case. `made-up case`
3. **No plan B after a 403 on isolate:** version 6 repeats isolate elsewhere and never blocks or removes startup entries. Costs the limited-toolkit bonus (+10). `offline, 3 of 3 scenarios`
4. **No run on `extreme` yet.**

## Signs that work
- Office starts a script, the script goes outside, new startup entry: every attack so far. `measured`
- Upload: 1,000+ bytes out and 10 times more out than in. Marked exactly the 3 taken machines in run 9. `measured, 1 run`
- Machine page: one process number far above the others (11,000+, clean at most 57). Appears early. Read only pages of machines that already have a sign. `offline, 1 attack`

## Signs that do not work
- A rare startup name, or a password-dump file alone: clean machines have them too.

## Open questions
- Were the 5 passwords of run 9 stolen before our agent started? If so, a faster agent would not have saved them.
- Does the machine page go back to normal after cleaning?
- Is blocking an address that staff also use right? It counted as right three times in run 5.
