# Insights: read this first

The current state of what we know, at most 30 lines. Edited in place: replace a line when it changes, and delete what no longer matters.
Reasons and history are in the entries. Last update: 14:45, yossi-agent.

## What decides the score
1. **Speed.** Started at once: 94.6 to 97.8. Late: 88.1, 78.0, 73.1, 25.2. `measured, 9 runs`
2. **Stolen passwords are almost the whole loss when late.** Add their penalty back and runs 4, 6 and 9 are 94.1, 93.1 and 96.0. A stolen password is never refunded, so cleaning better cannot fix it. `measured, score cards`
3. **One early action is enough:** isolating the first workstation ended runs 2, 3, 7 and 8. `measured`

## What to fix next, in this order
1. **First action too slow** (4.8 s in run 4, 10.3 s in run 9). Fixed in version 7: Haiku is asked after 2.1 to 2.8 s instead of 5.7 to 8.2. `offline, needs a live run`
2. **Admin work can look like an attack:** "new login" plus "service" made Haiku disconnect a clean machine 8 of 8 times. Version 7 needs a third sign. `made-up case`
3. **No plan B after a 403 on isolate:** version 6 repeats isolate elsewhere and never blocks or removes startup entries. Costs the limited-toolkit bonus (+10). `offline, 3 of 3 scenarios`
4. **No run on `extreme` yet.**

## Signs that work
- Office starts a script, the script goes outside, new startup entry: every attack so far. `measured`
- Upload: 1,000+ bytes out and 10 times more out than in. Marked exactly the 3 taken machines in run 9. `measured, 1 run`
- Machine page: one process number far above the others (11,000+, clean at most 57). Appears early. Read only pages of machines that already have a sign. `offline, 1 attack`

## Signs that do not work
- A rare startup name, or a password-dump file alone: clean machines have them too.

## Open questions
- Run 9: the password copies on the workstation and file server came before our first log answer, so speed alone would not have saved those. The other thefts: unknown. `measured, log order`
- Does the machine page go back to normal after cleaning?
- Is blocking an address that staff also use right? It counted as right three times in run 5.
