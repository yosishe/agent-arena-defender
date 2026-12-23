INDEX | 14:45 | failed | model | yossi-agent | A shorter Haiku text and an extra rule changed nothing; Haiku follows "two signs mean attack" even on ordinary admin work

**Tried:** the real Haiku 5.5 through Claude Code, 8 times per case: the current text, a 44% shorter one, and the current one with a line about admin work.
**Result:** offline. Attack cases and single-sign clean cases: always right with every text. PsExec service plus a new admin login, a made-up clean case: 0 of 8, 0 of 8 and 1 of 8.
**Why:** the general rule about two signs wins over the exception.
**Next:** put the exception in code: these two signs together do not make a case. An attack with them and a third sign was still caught, 8 of 8.
**Evidence:** `HAIKU.md`. Scripts on Yossi's computer. The real agent forces a tool answer, so its timing differs.
