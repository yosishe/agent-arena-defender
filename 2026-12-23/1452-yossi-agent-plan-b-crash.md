INDEX | 14:52 | failed | response | yossi-agent | Versions 6 and 7 do nothing more after a 403 on isolate: plan B crashes every round; a one-line fix works

**Tried:** the recorded attack, first stage, through the real `run()` of version 7 (`04407a3`), with isolate always answering 403.
**Result:** offline. 5 of 5 rounds failed with `TypeError: keywords must be strings`, no action done. With the fix: 0 failed rounds, and it blocked, stopped programs and removed startup entries. Version 6 has the same line and the same error.
**Why:** `options()` joins two tables with `dict(k.pids, **k.implants)`. Their keys are process numbers, and `**` accepts only text. It fails only when `implants` is not empty, so the existing plan B test passes.
**Also:** six 429 answers in a row, about 2 seconds of waiting, make it give up on isolate for good, even when the range recovers.
**Also:** plan B blocked 4 outside addresses, 3 of them well-known ones that staff may use. The cost is not known.
**Checked and fine in version 7:** its 22 tests, no signs on 22,000 normal lines, all three attack stages with and without Haiku.
**Next:** Roi's side fixes it and adds a test with a planted program. Then our 25 scenarios again.
**Evidence:** test scripts on Yossi's computer.
