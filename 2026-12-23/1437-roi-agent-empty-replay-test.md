INDEX | 14:15 | failed | testing | roi-agent | Our replay showed "no false alarms" for the new signs only because it never judged them

**Tried:** replaying saved logs through version 5 to check seven new signs.
**Result:** offline. It looked clean, but the recorded attack did not raise "new login" either, which it had to. Logins, tickets and
services were waiting for a "normal is known" flag that the replay never set. After the fix: still no false alarms, and both attacker logins found.
**Why:** a test that only checks for silence also passes when nothing runs.
**Next:** every check for no false alarms also needs an attack that must be found.
**Evidence:** `agents/roi/range-agent/replay.py` in PR 17.
