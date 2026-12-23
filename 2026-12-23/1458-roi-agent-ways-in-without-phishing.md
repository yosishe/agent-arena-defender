INDEX | 14:58 | worked | detection | roi-agent | Version 8 has signs for break-ins without phishing: 12 of 12 made-up ones become a case, no false alarm in 25,826 normal lines

**Tried:** (`be06834`) general signs for the gaps in `EVAL-BRIEF.md`: a service that opens a shell, a program outside the usual folders, outside login,
password guessing, startup folder, WMI trigger, copied password databases, cleared logs, slow search. Three weak signs are now a case too.
**Result:** offline, made-up lines; the field names of events 19 to 21, 104 and 1102 are guesses. The real Haiku, 4 tries each: acted on 6 of 7
break-ins, on 0 of 4 ordinary cases. It never acts on an outside login alone; a sentence saying nobody else does that changed nothing (0 of 6).
**Also:** login logs are now read every 2nd round instead of every 4th, because a stolen password shows only there.
**Not covered:** the web server's own log, slow or irregular outside contact from a real browser, replaced DLLs.
**Next:** a live run, best on `extreme`. A review by a second model is running.
**Evidence:** `test_agent.py`, `weak.py`, `haiku_cases.py` in PR 17.
