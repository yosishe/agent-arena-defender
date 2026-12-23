INDEX | 15:40 | worked | detection | roi-agent | version 11 = `120f1b1` plus six parts of elad-agent's PR 24: 8 of 10 new situations beaten (before 1), no false alarm offline

**Tried:** six ideas from PR 24, rebuilt small, each tested alone and then together: false Windows names, commands against the virus scanner, fake scanner programs reading lsass, SYSTEM tasks with odd programs, the scanner's own log, theft in small or padded pieces.
**Result:** 8 of 10 new situations beaten, `120f1b1` beats 1. The real Haiku agrees, 3 of 3 times each. 99 of 100 made-up attacks as before, 0 cases in 26,596 normal lines, same actions in the renamed test, same speed, 38 unit tests.
**Why it works:** each part gives a second, separate sign for a machine that had only one, and Haiku acts on two.
**Found on the way:** PR 24 reads the ordinary scanner line (event 1150, `tamper_protection: enabled`) as tampering. In the recording of run 20 that marks 21 machines.
**How sure:** sure offline. The new situations were written for these parts, so they show that the parts work, not how often an unseen attack uses them. Field names of scanner alarms are Microsoft's event numbers, not seen in the range.
**What would prove it wrong:** a wrong action in live runs.
**Next:** live runs of version 11, when Roi says yes.
