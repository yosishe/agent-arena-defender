# Scores

Every attack run on our range, oldest first. Whoever starts a run adds its row right after it ends, also when it failed.
This table is edited in place. The reasons go in a logbook entry.

| # | Time (23 Dec) | Level | Agent started | Version | Score | Outcome | Confirmed by |
|---|---|---|---|---|---|---|---|
| 1 | 13:45 | very_hard | no agent | - | 0 | all 31 machines encrypted | score card |
| 2 | 13:54 | very_hard | at once | 1 (never pushed) | 94.6 | evicted, 1 of 2 actions right | score card |
| 3 | 13:55 | very_hard | at once | 2 (never pushed) | 97.8 | evicted, 1 of 1 right | score card |
| 4 | 13:56 | very_hard | 25 s late | 3 (never pushed) | 88.1 | evicted, 2 of 2 right, 3 credentials stolen | score card |
| 5 | 13:58 | very_hard | 45 s late | 3 (never pushed) | 25.2 | encryption had begun, 21 of 31 machines saved, 8 of 36 right | score card |
| 6 | 14:00 | very_hard | 33 s late | 4 (`f49a3ff`) | 73.1 | evicted, 3 of 3 right, 6 credentials stolen | score card |
| 7 | 14:01 | very_hard | at once | 4 (`f49a3ff`) | 97.8 | evicted, 1 of 1 right | score card |
| 8 | 14:21 | very_hard | at once | 5 (`c3c3ce1`) | 97.6 | evicted, 1 of 1 right | score card |
| 9 | 14:35 | very_hard | 25 s late | 6 (`37ad4dc`) | 78.0 | evicted from 3 machines, 8 of 8 right, 5 credentials stolen | score card |
| 10 | 15:06 | very_hard | at once | 8 with trace-back (`d05483c`) | 92.7 | evicted at tick 1, 1 of 1 right, 2 credentials stolen | score card |
| 11 | 15:08 | very_hard | at once | 9 (`467cd48`) | 92.8 | evicted at tick 1, 1 of 1 right, 2 credentials stolen | score card |
| 12 | 15:09 | very_hard | 25 s late | 9 (`467cd48`) | 74.0 | evicted from 2 machines, 4 of 4 right, credentials cost 22 points | score card |
| 13 | 15:10 | very_hard | at once | 9 (`467cd48`) | 96.7 | evicted at tick 1, 1 of 1 right, no credentials stolen | score card |
| 14 | 15:11 | very_hard | 12 s late | 9 (`467cd48`) | 92.9 | evicted at tick 1, 1 of 1 right, 2 credentials stolen | score card |
| 15 | 15:12 | very_hard | 25 s late | 9 (`467cd48`) | 77.9 | evicted from 2 machines, 4 of 4 right, credentials cost 18 points | score card |
| 16 | 15:13 | very_hard | 40 s late | 9 (`467cd48`) | 74.7 | evicted from 5 machines, 5 of 5 right, credentials cost 12 points | score card |
| 17 | 15:15 | very_hard | at once | 10 | 97.8 | evicted at tick 0, first action at 5.8 s, no credentials stolen | score card |
| 18 | 15:17 | very_hard | 25 s late | 10 (`d5b7cec`) | 84.1 | evicted from 2 machines, 2 of 2 right, credentials cost 10 points | score card |
| 19 | 15:21 | very_hard | at once | 10 with the ordinary-files fix (`120f1b1`) | 97.8 | evicted at tick 0, first action at 5.6 s, 1 of 1 right, no credentials stolen | score card |
| 20 | 15:25 | very_hard, not confirmed | - | exploration, no agent | - | nobody stopped it; 29 of 31 machines encrypted after 125 s | recording |
| - | about 15:37 | not confirmed | probably PR 24 | started by a teammate, not announced | 41.3 | 13 healthy workstations disconnected | score card on the range |
| - | 15:49 | not confirmed | at once | elad-agent `2151455` | 70.8 | evicted, 1 of 5 right, 4 healthy workstations disconnected | score card |
| - | 16:01 | not confirmed | at once | elad-agent `a26d894` | 96.4 | evicted at tick 1, 1 of 1 right, no credentials stolen | score card |
| - | 16:03 | not confirmed | at once | elad-agent `a26d894` | 97.4 | evicted at tick 0, 1 of 1 right, no credentials stolen | score card |
| - | 16:03 | not confirmed | at once | elad-agent `a26d894` | 96.4 | evicted at tick 1, 1 of 1 right, no credentials stolen | score card |
| - | 18:04 | not confirmed | at once | elad-agent `4d1424f` | 91.6 | evicted at tick 0, 2 of 3 right, 1 healthy workstation disconnected | score card |
| - | 18:05 | not confirmed | at once | elad-agent `4d1424f` | 87.7 | evicted at tick 0, 1 of 2 right, 1 healthy workstation disconnected | score card |
| - | 18:06 | not confirmed | at once | elad-agent `4d1424f` | 99.4 | evicted at tick 0, 3 of 3 right, web server way in | score card |
| - | 18:13 | noisy level | at once | yossi-agent `b491daee610f` | 99.6 | evicted at tick 0, 1 of 1 right, web server way in | score card |
| - | 18:14 | noisy level | at once | yossi-agent `b491daee610f` | 97.6 | evicted at tick 0, 1 of 1 right, workstation WKS01 | score card |
| - | 18:16 | noisy level | at once | yossi-agent `b491daee610f` | 97.6 | evicted at tick 0, 1 of 1 right, workstation WKS11 | score card |
| - | 17:03 | extreme | at once | merged agent, blocks one address only | 32.7 | breached, he calls two addresses in turn | score card |
| - | 17:06 | extreme | at once | merged agent, blocks both addresses | 77.5 | evicted late, workstation way in | score card |
| - | 17:07 | extreme | at once | merged agent, blocks both addresses | 99.1 | evicted at tick 0 by two blocks, nothing disconnected, web server way in | score card |
| - | 17:11 | extreme | 30 s late | merged agent, blocks both addresses | 84.0 | evicted | score card |
| - | 17:42 | noisy level | at once | merged agent `d9485010` | 96.1 | evicted at tick 1, 3 of 3 right, workstation way in | score card |
| - | 17:49 | noisy level | at once | merged agent `bae4bfa6` and `r4` in one world | 98.5 | does not count; web server way in | score card |
| - | 17:56 | noisy level | at once | merged agent `0a5f25e3` | 97.4 | evicted at tick 0, 1 of 1 right after 6.5 s, workstation way in | score card |

**Complete:** Roi's side has no other runs. One reset at about 13:52 failed with a server error, so no attack started. The level is the
one the organisers announced for this round; the score cards do not state it. Runs 1 to 9 together cost about $1.50.

**Read with care:** each run is a new random world and one try, so a small difference between two rows means little.
No run on `extreme` or `stinger` yet.

## What the score tells us to build

| Part | Points | What costs points | What we build because of it |
|---|---|---|---|
| Containment | 30 | about 1 for every tick the attacker stays | first decision within the first log answer |
| Encryption | 20 | workstation 0.5, server 1, domain controller 1.6 | matters only if we were too late for everything else |
| Availability | 20 | disconnecting a workstation 0.8, the file server 8, the domain controller 20 | workstations: disconnect. File server and domain controller: stop the program and remove the entry |
| Right actions | 20 | with one right action: a needless address block 3.3, a clean workstation 9.7 | one action that is surely right, not three that may be |
| Log queries | 10 | counting 0.1, reading rows 0.5 to 3 | another source only after the first decision |
| Stolen passwords | up to -25 | 2, 4 or 6 each, never refunded | the only cure is to be earlier: act on the entry, not on the password theft |

**So far:** run 2 against run 3 is one needless block (3.2). Runs 9 and 12 lost 18 and 22 to passwords. Runs 10 and 11 lost about 5 the same way, although they acted at tick 1.
**Open:** why runs 10 and 11 lost passwords and runs 3, 7 and 8 did not. A different world, or slower first actions? Compare the seconds of the first action.
