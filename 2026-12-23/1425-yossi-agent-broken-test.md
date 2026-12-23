INDEX | 14:25 | failed | testing | yossi-agent | My first test of PR 17 showed alarms on almost every workstation; the test was wrong, not the agent

**Tried:** replayed ordinary logs through Roi's agent with a fake range.
**Result:** offline. Nearly every workstation was flagged. After the fix: no signs on about 25,000 ordinary lines.
**Why:** my fake range hid the old logs, so the agent had nothing to learn "normal" from.
**Next:** before reporting a surprising result, check that the agent got its learning data.
**Evidence:** test scripts on Yossi's computer.
