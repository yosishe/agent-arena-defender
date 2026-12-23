# Range agent (event day, 23 Dec 2026)

`agent.py` is the single file we upload. Standard library only, Python 3.9.

1. It reads only new endpoint logs and turns behaviour into signs: a program that is not a browser going outside, a new
   startup entry or task, a remote start, password-dump files, many machines contacted at once, group policy changes.
2. It joins the signs into one case per machine and lists the sensible actions.
3. Claude Haiku picks the actions. If Haiku cannot be reached, only cases with several signs are acted on.
4. Never offered: isolating the domain controller, shutting everything down, blocking an address that many staff use.

## Results on `very_hard` (each run a new random world, one run per row)

| Agent started | Version | Score | Result |
|---|---|---|---|
| no agent | - | 0 | all 31 machines encrypted |
| at once | first | 94.6 | evicted; one wasted block, since removed |
| at once | second | 97.8 | evicted |
| 25 s late | third | 88.1 | evicted, 2 machines had been taken |
| 45 s late | third | 25.2 | encryption had begun; 21 of 31 machines saved |
| 33 s late | current | 73.1 | evicted, 3 machines had been taken, 6 credentials stolen |
| at once | current | 97.8 | evicted |

Seven attacks cost about $1.20 in total, by the score cards.

**Not tested live:** `extreme` and `stinger`; cleaning the file server; the current rescue step (Haiku decides, machines
isolated in parallel). Those are only checked offline.

**Learned from the 45 s run's score card:** stopping the planted program and removing one startup entry on the domain controller
counted as effective; a second entry with the same name counted as wrong. Blocking three remote-control addresses that staff
also use counted as effective too, so rule 4 above is probably too strict about addresses. Not changed or tested yet.

## What the attacker did in the recorded, undefended run (about one minute to the first encryption)

| Step | What the logs showed |
|---|---|
| Entry | An Office program starts PowerShell, which connects to an outside address the staff do not use |
| Staying | A startup entry and a task that copy the name of a real one; the entry points to a different program |
| Remote control | System programs calling well-known addresses that the staff also use |
| Passwords | A crash-report program writes a copy of the password memory (lsass) |
| Looking around | One machine contacts every other machine and lists its administrators |
| Moving | The planted program is started remotely on the file server, then on the domain controller |
| Control | A new administrator account and a new group policy on the domain controller |
| Goal | An encryption script, shared from the domain controller, runs on every machine |

## Files

`python test_agent.py` works anywhere, with made-up logs. The rest needs the organisers' kit and our own `.env`: copy the
scripts into `private/` (ignored by Git), put the kit and `agent.py` in `private/starter-kit`, and run from that folder.

| File | Use |
|---|---|
| `live.py runN [seconds late]` | Resets the range, starts one attack, runs the agent, saves the score. **Spends budget.** |
| `record.py`, `clean.py`, `see.py` | Record an undefended attack (**spends budget**), save clean logs, show what is unusual |
| `replay.py`, `offline.py` | Replay a recording through the agent, with no range or model calls |
| `env.py`, `check.py` | Read `.env` without printing it; check keys, budget and speed |

Only Roi starts or resets attacks: everyone shares one range.
