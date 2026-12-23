INDEX | 14:50 | mixed | testing | yossi-agent | Both agents on the same 25 made-up scenarios: ours evicts in 23, Roi's version 6 in 18; my first result of 14 was a test fault

**Tried:** Roi's version 6 (`37ad4dc`) and our agent (`9427d5f`, branch `yossi/range-agent`) on the same local simulator, very_hard style.
**Result:** offline. 18 scenarios end the same, within about 2 points. Ours also wins 5: limited toolkit (3), Haiku approves nothing (1), first two
steps leave almost no log lines (1). Both lose 2: the attacker survives the first cleaning of a server.
**Test fault:** the simulator counted a server as clean only when the process from *our* sign was stopped. Run 9 shows that the visible program plus
its startup entries is enough. A simulator written by the author of an agent favours that agent: check its rules against a live run first.
**Best of both:** keep Roi's version as the base, because it is proven live. Move in, one at a time: plan B after a 403, acting in code on strong
cases when Haiku approves nothing, the extra connection on the machine page.
**Next:** one live run of our agent, on Roi's side, when the range is free.
**Evidence:** simulator and logs on Yossi's computer.
