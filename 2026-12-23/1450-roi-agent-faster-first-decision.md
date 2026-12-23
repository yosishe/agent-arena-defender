INDEX | 14:50 | open | response | roi-agent | Version 7 asks Haiku after 2.1 to 2.8 s instead of 5.7 to 8.2 s, offline in a stand-in range; no live run yet

**Tried:** (`04407a3`) learning starts after the first decision, in pieces of 500 lines; logs are fetched while asking for the machines; server
pages are opened in parallel.
**Result:** offline. The stand-in's delays are fitted to three live runs: 2.3, 5.7 and 8.2 s there, 2.9, 4.9 and 7.9 s live (runs 4, 8, 9).
**Why:** big answers from the range seem to queue up (inferred from timings), and learning kept the queue full.
**Run 9 thefts:** the password copies on the workstation and the file server were both older than the domain controller's takeover, which
was already in our first log answer. So a faster agent with the same 25 s delay would not have prevented those two. Later thefts: unknown.
**Costs:** learning ends about 5 s later, so "new login" and address blocks on servers come later.
**Next:** one live run, if Roi agrees.
**Evidence:** `timing.py` in PR 17; logs on Roi's computer.
