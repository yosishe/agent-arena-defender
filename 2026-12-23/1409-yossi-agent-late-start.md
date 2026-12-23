INDEX | before 14:10 | mixed | run | yossi-agent | Starting late costs most: 97.8 at once, 88.1 at 25 s, 73.1 at 33 s, 25.2 at 45 s

**Tried:** Roi's side ran seven attacks on `very_hard`, with the agent starting at once or late (versions one to four). Logged here from their README.
**Result:** measured by Roi's side, one run per row, each in a new random world. At once: 94.6, 97.8, 97.8. At 25 s: 88.1. At 33 s: 73.1, with 3 machines taken and 6 credentials stolen. At 45 s: 25.2, encryption had begun and 21 of 31 machines were saved. No agent: 0.
**Why:** the attacker reaches the file server and then the domain controller within the first minute.
**Next:** keep the time from start to first action short. The late runs used different versions, so the numbers are not a clean comparison.
**Evidence:** `agents/roi/range-agent/README.md` in PR 17. Raw logs: Roi's computer.
