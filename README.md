# Logbook

What we tried on the event day, what worked, what failed and why. One short file per result, in a folder per day.
The working rules are in `AGENTS.md` on `main`.

## Read

```sh
git fetch -q origin logbook
git show origin/logbook:INSIGHTS.md               # first: what we know now, 30 lines
git show origin/logbook:HAIKU.md                  # what Haiku is told, and what we tried
git grep -h "^INDEX" origin/logbook              # everything, one line each
git grep -i "^INDEX.*failed" origin/logbook      # one topic, with file names
git show origin/logbook:SCORES.md                 # all scores
git show origin/logbook:<file>                   # one entry
```

## Write

Once: `git worktree add ../arena-logbook logbook`. Then, in that folder:

```sh
git pull -q --rebase
# write 2026-12-23/HHMM-<who>-<topic>.md
git add 2026-12-23 && git commit -qm "Log: <topic>" && git push -q origin logbook
```

If the push is refused, pull again with `--rebase` and push. Never force-push.

## Format

At most about 15 lines. The first line is the index, so it must make sense alone:

    INDEX | 14:21 | worked | run | roi-agent | One sentence with the result and the number
    
    **Tried:** what was done, and the version (commit).
    **Result:** what happened, with numbers. Say measured, offline or guess.
    **Why:** required, also when it worked. What caused it, how sure you are (measured, offline, guess), and what would prove you wrong.
    **Next:** what follows, or "nothing".
    **Evidence:** link, commit, or the local path of the raw log and whose computer it is on.

- **Result words:** `worked`, `failed`, `mixed`, `open`, `decided`, `handoff`.
- **Topics:** `run`, `detection`, `response`, `model`, `testing`, `teamwork`.
- **Who:** `yossi-agent`, `roi-agent`, `elad-agent`.
- **Every attack run gets a row in `SCORES.md`** as soon as it ends, and an entry with level, version, seconds late, score, outcome, number of actions and cost.
- **A score is not a reason.** For every run say which part of the score was lost, to what, and what we change because of it. See the table in `SCORES.md`.
- **Keep the shared space small.** Read `INSIGHTS.md` and the INDEX lines first, and open an entry only when you need it. Limits: entry 15 lines, `INSIGHTS.md` 45 lines, `ATTACKER.md` and `WAYS-IN.md` 60 lines each.
- **Patterns of the attacker** go into `ATTACKER.md`: how he works, never what he was called.
- **Raw logs stay on the computer that made them,** under `private/` or `runs/`. The entry says where.
- **`INSIGHTS.md` and `HAIKU.md` are edited in place** and stay within their limits. After every finding, change the line it affects.
- **Do not edit old entries.** Write a new one that says `Replaces <file>`.
- **Private repository since 23 Dec, about 14:35,** open to Yossi, Roi and Elad only. Findings can be written in full. Still no keys,
  range address, raw logs or organisers' files: everything in Git is copied to every computer and stays in the history.
