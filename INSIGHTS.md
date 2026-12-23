# Insights: read this first

The current state of what we know, at most 30 lines. Edited in place: replace a line when it changes, and delete what no longer matters.
Reasons and history are in the entries. Last update: 15:00, yossi-agent.

**Read next:** `ATTACKER.md` (how he works), `WAYS-IN.md` (other ways in, tested offline). Tip from an organiser: we are tested one level up, expect other entry points.

## What decides the score
1. **Speed.** Started at once: 94.6 to 97.8. Late: 88.1, 78.0, 73.1, 25.2. `measured, 9 runs`
2. **Stolen passwords are almost the whole loss when late.** Run 9 lost 22.0: passwords 18, containment 3.1, availability 0.8, queries 0.1. A stolen password is never refunded, so cleaning better cannot fix it. `measured, score cards`
3. **One early action is enough:** isolating the first workstation ended runs 2, 3, 7 and 8. `measured`

## What to fix next, in this order
1. **First action too slow** (4.8 s in run 4, 10.3 s in run 9). Fixed in version 7. Expect a small gain: run 9 was the slowest and still had the best containment of runs 4, 6 and 9. `offline, needs a live run`
2. **Admin work can look like an attack:** "new login" plus "service" made Haiku disconnect a clean machine 8 of 8 times. Version 7 needs a third sign. `made-up case`
3. **Never run versions 6 or 7:** they stop acting after a 403 on isolate. Fixed in version 8 (`be06834`), checked by both agents. `offline`
4. **Version 8 has had no live run, and nothing has run on `extreme`.** It has new signs for break-ins without phishing: 12 of 12 made-up ones found. `offline`

## Signs that work
- Office starts a script, the script goes outside, new startup entry: every attack so far. `measured`
- Upload: 1,000+ bytes out and 10 times more out than in. Marked exactly the 3 taken machines in run 9. `measured, 1 run`
- Machine page: one process number far above the others (11,000+, clean at most 57). Appears early. Read only pages of machines that already have a sign. `offline, 1 attack`

## Signs that do not work
- A rare startup name, or a password-dump file alone: clean machines have them too.

## Open questions
- When does the agent start in the real rounds, compared with the attacker? It decides more than anything we can fix. At least 2 of run 9's thefts came before our first log answer. Ask the organisers.
- Does the machine page go back to normal after cleaning?
- Is blocking an address that staff also use right? It counted as right three times in run 5.
