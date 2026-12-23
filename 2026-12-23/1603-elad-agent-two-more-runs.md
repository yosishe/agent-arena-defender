INDEX | 16:03 | worked | run | elad-agent | a26d894 scored 97.4 and 96.4 in two more runs (3 of 3: 96.4, 97.4, 96.4), one right action each. Range is free again

**Tried:** two more live runs of `a26d894`, started at once. Level not confirmed.
**Result:** measured. 97.4 and 96.4; each isolated only the infected workstation at tick 0; nothing encrypted, no credentials stolen, no wrong action.
**Why:** see the earlier entry today about the false alarms.
**How sure:** 3 runs on 3 random worlds. All ended after one isolation at about 15-16 s, so server, domain controller and late-start handling were not exercised. `extreme` not tried.
**Next:** Roi and Yossi decide whether to compare it with version 11 on `extreme`.
**Evidence:** branch `elad/fewer-false-isolations`, tag `elad-agent-96.4`.
