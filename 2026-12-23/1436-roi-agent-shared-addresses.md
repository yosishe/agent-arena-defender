INDEX | 14:09 | failed | response | roi-agent | Our rule "never block an address the staff also use" is probably wrong: three such blocks counted as correct in run 5

**Tried:** the agent never blocks an outside address that three or more machines use, to avoid hurting the staff.
**Result:** measured once, in run 5: three blocks of shared addresses used for remote control all counted as effective.
**Why:** the score seems to ask only whether the attacker uses the address, not who else does. One run, so not certain.
**Next:** open. The rule still stands, except when the range refuses to disconnect a machine.
**Evidence:** score card on Roi's computer, `private/runs/run5`.
