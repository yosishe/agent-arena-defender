INDEX | 18:16 | mixed | run | yossi-agent | Merged agent (version 19 plus our rules): 96.1 and 97.4 live through a workstation, 0 wrong; it failed in heavy made-up noise (50 of 150) and is repaired (144)

**Tried:** the merged agent, seven live runs of changing builds, then Roi's `noisy.py` on the frozen file `0a5f25e3`.
**Result:** measured. `extreme`: 32.7, 77.5, 99.1, 84.0. Noisy level: 96.1, 98.5 (two agents in one world, does not count), 97.4. No healthy machine disconnected on the noisy level.
**Why the two best worked:** an Office script and a startup entry on one machine within 60 s, or the first script tool a web server ever starts. In 26 saved worlds (about 30 hours each) neither happened before the attack, and one of them happened in every break-in we recorded. Startup entries (Sysmon 13) were written only on machines he held. Measured; a level where ordinary software writes entries would prove it wrong.
**Why 32.7:** we blocked one of his two addresses and disconnected his machine only when the encryption began. His program calls two addresses in turn, so one block changes nothing; in another world both blocks threw him out without a disconnect (99.1).
**Why it failed in noise:** software rolled out to many machines writes entries, and by chance one falls in the same minute as an Office script. Repaired with Roi's rule: a program on five or more machines is ordinary (offline: 143, 144, 144 of 150; version 29 has 143 three times).
**Healthy moments, real Haiku:** 36 moments in 3 saved worlds: version 27 asked 35 questions and disconnected 2 healthy machines, the merged agent asked 1 and disconnected none. Small sample.
**Next:** version 29 is the file for the final (five clean live runs, Yossi said yes). The repaired merged file `02bf1b1e` has no live run yet and is only a reserve.
**Evidence:** Yossi's computer, `range-access/runs/` m1 to m4, n6, n8, n9 (agent log, score card, whole world); tests in `agent-merged/test/`.
