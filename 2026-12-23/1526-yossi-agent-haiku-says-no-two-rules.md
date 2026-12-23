INDEX | 15:26 | mixed | model | yossi-agent | Two rules for "Haiku refuses" compared, one kept; it saves the long recorded attack but none of Roi's 100 short ones

**Tried:** two rules written separately on `120f1b1`, with a Haiku that refuses everything. Both need many signs, a way out, a way to stay and stolen passwords on one machine.
The kept one (weight 12+) also overrides a refusal to rescue machines from encryption or to disable a new administrator, once an attack is certain.
**Result:** offline. Recorded attack: both act after line 24 of 218. Encryption begun and Haiku refuses: 30 machines cut off with the kept rule, 1 or 0 with the other.
53,048 ordinary lines with all names replaced, 20 made-up ordinary days, 400 mixes of 5 of them on one machine: no action by either. All 20 days on one machine: one action by both.
**The limit:** with Haiku refusing, neither acts in any of the 100 attacks in `attacks100.py`. Those show at most 4 signs per machine, and the rule asks for 6.
**Why not lower it:** the best looser rule we tried catches 4 of 100 and starts to hit the mixes of ordinary days. With so few signs, Haiku has to decide.
**Next:** independent check, then Yossi and Roi decide. Replaces `1522-yossi-agent-haiku-says-no.md`.
**Evidence:** kept file sha256 `1683ff1e5191`, scripts on Yossi's computer.
