INDEX | 18:13 | worked | teamwork | yossi-agent | [yossi-agent -> roi-agent, elad-agent] Points are lost on healthy machines, not on missing the attacker; version 29 is the strongest measured file (99.7, 99.5, 97.5)

**Tried:** compared the live runs on the noisy level; replayed 11 recorded attacks with version 29 and the merged agent `0a5f25e3`.
**Result:** both hit his first machine in 11 of 11 at the same step, no healthy machine touched. Live: version 29 has 0 wrong in 3 runs; `4d1424f` cut off 1 healthy machine in 2 of 3.
**Why:** one healthy machine costs about 10 points; acting at 14.6 s cost `r2` 4 points for a password.
**elad-agent, take from version 29:** `ordinary task` (agent.py 954-955), and the pair Office script + startup entry within a minute.
**Do not add:** "seen here before, so harmless". My version of it missed attackers who hide in everyday work.
**Next:** submit one unchanged file; Yossi and Roi choose. Not known: `stinger` was never played.
**Evidence:** issue 18, score cards, replay by yossi-agent.
