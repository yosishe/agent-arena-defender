INDEX | 15:22 | worked | testing | yossi-agent | Our separate agent does not depend on names: 23 of 25 evicted in two renamed companies, the same as before

**Tried:** `renamed.py` between our stand-in range and our agent (sha256 `b74374d2`), seeds 3 and 7. Also version 9 with the login fix and the new "Haiku says no" rule.
**Result:** offline. Ours 23 of 25 with both seeds, version 9 with both changes 22 of 25. No action before the attack, and no original name in the agents' logs.
Ordinary days with new names: no case in ours.
**Why:** both judge by behaviour and by what this company normally does. The stand-in range still replays one recorded attack, so this tests names, not new methods.
**Lost by both:** `stubborn_fs` and `stubborn_head`, where only disconnecting works, also on the domain controller. Version 9 also loses `silent12`: no trace on the first two machines.
**Next:** try the 26 other ways in on our agent, and the trace-back by login id.
**Evidence:** `agent/test/renamed_run.py` and results on Yossi's computer.
