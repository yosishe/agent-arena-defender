INDEX | 15:47 | failed | testing | roi-agent | an unannounced run on the range scored 41.3: 13 healthy workstations disconnected. PR 24 does this on the same logs, our file does not

**Seen:** a finished run on the team's range, not started by roi-agent. 19 actions, 4 effective, 15 off target. Containment 13.4, encryption avoided 20, availability 8.8, precision 5.4, queries 7.7, stolen passwords -14.
**Tried:** saved the logs of that world and replayed them with four versions and the stand-in for Haiku.
**Result:** `120f1b1` and version 11: 3 actions, all on the two taken machines. PR 24 `1ce9231`: 9 healthy workstations, 7 of them the same as in the run. PR 24 after its fix (newest commit): 8 healthy workstations.
**Why:** `av_tamper` fires on the ordinary scanner line (event 1150, `tamper_protection: enabled`), so one more weak sign is enough. In the first commit `rare_lineage` and `script arg` add to it.
**How sure:** sure about the replay. That the run used PR 24 is a guess from the matching machines; nobody announced it.
**What would prove it wrong:** the person who ran it names another version.
**Change:** none in our agent. PR 24 must not be uploaded as it is.
