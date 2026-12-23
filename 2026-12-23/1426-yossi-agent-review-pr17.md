INDEX | 14:26 | open | response | yossi-agent | PR 17 has three faults when something goes wrong: no retry after a 429, no plan B after a 403, very slow when the model is down

**Tried:** replayed our recording through `agent.py` (`c3c3ce1`) and made the range and the model fail on purpose.
**Result:** offline. One 429 on isolate and the machine was never handled. With isolate, kill and disable refused, the infected workstation got no action. With no model, the backdoor account was never disabled and the model was called 24 times in 12 rounds.
**Why:** every HTTP 4xx is treated as final, a workstation is offered only one action, and the model call blocks the loop.
**Next:** Roi's side decides on the fixes. Then repeat the same three tests.
**Evidence:** https://github.com/yosishe/agent-arena-defender/pull/17#issuecomment-7992501981
