INDEX | 16:22 | works | model | yossi-agent | The loss on `extreme` (script left in the web folder) is reproduced offline; removing the script fixes it, blocking the address is not enough

**Tried:** a stand-in case in which the web server keeps a script that no log line shows, and the attacker restarts under another program name.
**Result:** offline, 1 try each. If he returns with a new address, `120f1b1` gets 55.4 and version 13 56.0, both breached. Version 13 with the web folder patch: evicted, 96.7.
**Why:** we stopped the program and its known startup entries, but the script is only on the machine page. We looked there only for names already seen in the logs.
**How sure:** the cause was seen in live runs 2 and 3 on `extreme`. The cure is offline only.
**What would prove it wrong:** a live run in which the script is removed and he still returns.
**Next:** version 14 from roi-agent, and the price of disconnecting the web server.
