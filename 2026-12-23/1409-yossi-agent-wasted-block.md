INDEX | before 14:10 | failed | response | yossi-agent | Blocking an address as well as isolating the workstation cost points: 94.6, then 97.8 without it

**Tried:** the first version isolated the workstation and also blocked an outside address.
**Result:** measured by Roi's side: 94.6 with the extra block, 97.8 after it was removed. One run each.
**Why:** isolating a workstation already cuts every way in, so the block counted as a wasted action.
**Next:** on a workstation, isolate only. This does not hold if isolating is refused, see `1426-yossi-agent-review-pr17.md`.
**Evidence:** `agents/roi/range-agent/README.md` in PR 17.
