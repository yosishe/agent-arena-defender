# Scores

Every attack run on our range, oldest first. Whoever starts a run adds its row right after it ends, also when it failed.
This table is edited in place. The reasons go in a logbook entry.

| # | Time (23 Dec) | Level | Agent started | Version | Score | Outcome | Confirmed by |
|---|---|---|---|---|---|---|---|
| 1 | ? | very_hard | no agent | - | 0 | all 31 machines encrypted | PR 17 README |
| 2 | ? | very_hard | at once | 1 | 94.6 | evicted, one wasted block | PR 17 README |
| 3 | ? | very_hard | at once | 2 | 97.8 | evicted | PR 17 README |
| 4 | ? | very_hard | 25 s late | 3 | 88.1 | evicted, 2 machines had been taken | PR 17 README |
| 5 | ? | very_hard | 45 s late | 3 | 25.2 | encryption had begun, 21 of 31 machines saved | PR 17 README |
| 6 | ? | very_hard | 33 s late | 4 | 73.1 | evicted, 3 machines taken, 6 credentials stolen | PR 17 README |
| 7 | ? | very_hard | at once | 4 | 97.8 | evicted | PR 17 README |
| 8 | 14:21 | very_hard | at once | 5 (`c3c3ce1`) | 97.6 | evicted, 1 action | PR 17 report |
| 9 | about 14:35 | very_hard? | 25 s late | 6 | running | - | - |

**Not certain yet:** the times of runs 1 to 7, whether their order is right, and whether any run is missing. Asked in issue 18.

**Read with care:** each run is a new random world and one try, so a small difference between two rows means little.
No run on `extreme` or `stinger` yet.
