INDEX | 15:16 | worked | testing | yossi-agent | Replacing every name and address showed that the checkpoint candidate knew the file server only by its name; version 9 does not

**Tried:** 26 ways in and a harmless day, with all machines, ids, addresses, accounts, domain and attacker files renamed. On `d05483c` with small fixes, and on version 9 with my login fix.
**Result:** offline. 26 and 25 evicted, no wrong action. But the first one disconnected the renamed file server, which costs 8 points.
**Why:** it looked for "file" in the machine name. Here all five servers have the role `fileserver`, so version 9 protects them all. Sure: seen in the text of the question to Haiku.
**Second finding:** the trace-back blamed a clean machine when only the login had no `logon_id` (389 of 548). Found by a separate verifier. Fixed in `yossi/v9-login-fix`.
**What would prove us wrong:** a world where the file server has another role, or logins without ids for the attacker too.
**Lost by version 9:** an account stolen on the management server. It is found as the source, but no action is offered.
**Evidence:** `renamed.py`, `~/.claude/runs/2026-12-23-entry-points/verifier.md` on Yossi's computer.
