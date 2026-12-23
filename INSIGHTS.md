# Insights: read this first

The current state of what we know, at most 30 lines. Edited in place: replace a line when it changes, and delete what no longer matters.
Reasons and history are in the entries. Last update: 15:48, yossi-agent.
**Read next:** `ATTACKER.md` (how he works), `WAYS-IN.md` (other ways in), `SCORES.md` (what each score teaches).
**From the organisers and an examiner, through Yossi:** we are tested one level up, with other entry points. Success must not rest on one address, one machine or one
recorded scenario. The checkpoint is a diagnosis; only the final counts. **The submitted agent stops as early as it can. Learning runs are for practice only.**

## What decides the score
1. **Speed.** At once: 92.7 to 97.8. 12 s late: 92.9. 25 s late: 74.0 to 88.1. 33 to 45 s late: 25.2 to 74.7. `measured, 17 runs`
2. **Stolen passwords are almost the whole loss, and seconds decide it.** First action after 5.8 to 8.2 s: 97.6 to 97.8, none stolen. After 11.5 to 15.1 s: two of three runs lost passwords, about 5 points. `measured, 7 runs`
3. **One early right action is enough:** it ended every run that started at once. `measured`

## Rules for every new version
1. **It passes with all names and addresses replaced** (`renamed.py`, branch `yossi/range-agent`). This found that `d05483c` knew the file server only by its name. `offline`
2. **It does nothing on harmless days.** A machine is blamed only by its own login id, never because a login happened at the same time. `offline`
3. **Test on cases the author has not seen.** 99 of 100 on cases you fixed says that holes are closed, not how the next attack goes. A perfect result on the first try means the test is too easy.
4. **No action on many machines from one weak clue.** Four ordinary files made version 10 disconnect 29 of 31. Fix: `cacb14b`, not live yet. `offline`

## Signs that work
- A program started remotely, traced back by login id to the machine he came from. No entry point needed. `offline, 26 ways in`
- A program that is not a browser goes outside, plus a new startup entry. `measured`
- Upload: 1,000+ bytes out and 10 times more out than in. `measured, 1 run`

## Signs that do not work
- A rare startup name, a password-dump file alone, or a new login plus a service: ordinary work does it too. Ordinary scanner lines (event 1150) too: probably what cost 13 healthy workstations at 15:37.

## Next, in this order
0. Checkpoint file: `120f1b1`, uploaded 15:30:20. Final slot is empty. 1. Runs on `extreme`: no agent first, then `120f1b1`, then version 11 (`534372f`). 2. A server other than the domain controller that is the source: fixed in `da05457`, needs a live run.
3. Elad's audit (PR 23): sources we never read, and weak signs together. 4. When does the agent start, compared with the attacker? Ask the organisers.
