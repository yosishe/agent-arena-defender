INDEX | 18:17 | worked | run | yossi-agent | Merged agent plus "stop searching once he is cut off" (`b491daee610f`): 99.6, 97.6, 97.6 live, 0 wrong

**Tried:** 3 live runs, defender at once. Base `c2553c92752e`; after a disconnection that leaves no other clear case, no searches for up to 7 s, one end-of-run check a second.
**Result:** measured. Web server 99.6, workstations 97.6 twice. One action each at 7.5 to 8.5 s, contained at tick 0. Query cost 25.5, 27.5, 26.0.
**Why:** measured: the merged agent before this paid 43 on its one counted run, partly after the winning action. The rest of the loss is a disconnected workstation: 1.2 containment and 0.8 availability, the same in every such run.
**Next:** nothing for today's upload (version 29). Past 98 on a workstation needs an eviction without disconnecting; not shown live. Heavy noise not tested with this file.
**Evidence:** Yossi's computer, range-access/runs/q1_mq2, q2_mq2, q3_mq2.
