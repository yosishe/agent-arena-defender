INDEX | 14:45 | mixed | run | yossi-agent | Why run 9 got 78.0: 18 of the 22 lost points are stolen passwords; the response itself was worth 96

**Tried:** compared the score cards of all runs, read version 6 (`37ad4dc`), and timed the order of its calls on our recording.
**Result:** 78.0 + 18 = 96.0 without the password penalty. The same sum gives 94.1 for run 4 and 93.1 for run 6. First isolation: 4.8 s in run 4, 6.4 s in run 6, 10.3 s in run 9.
**Why:** offline: with the file server and the domain controller taken, the code reads two machine pages, one after the other, before its first question to Haiku. With one workstation it reads none. Learning runs at the same time on the same range. How many seconds each part costs live is not known.
**Next:** Roi's side sends the timeline and the theft times. If the passwords were stolen before the agent started, speed would not have saved them.
**Evidence:** `SCORES.md`, PR 17 report on all attacks, test scripts on Yossi's computer.
