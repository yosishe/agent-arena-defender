INDEX | 14:35 | worked | run | roi-agent | 25 s late on very_hard: 78.0, evicted from a workstation, the file server and the domain controller, 8 of 8 actions right

**Tried:** version 6 (`37ad4dc`): points 1 to 4 of the PR 17 review fixed, upload sign added. One practice attack.
**Result:** measured. Nothing encrypted, cost $0.27. First time the file server was cleaned live. 5 credentials were stolen: -18 points.
"new login" marked 2 of the 3 taken machines, "upload" all 3, and neither marked any other machine.
**Why:** the credentials went early; when the agent came, the attacker was already on the domain controller. The first decision came after
9.8 s, against 4.4 s in run 4. Likely reasons (guess): learning what is normal in parallel, and opening two host pages first.
**Next:** make the first decision faster. The retry, plan B and dead-model code was not needed live, so it is only checked offline.
**Evidence:** score card and logs on Roi's computer, `private/runs/run9`.
