INDEX | 15:17 | worked | response | roi-agent | Looking only at Sysmon until the attack shows: first action at 5.8 s instead of 11.5 to 15.1 s

**Seen in 16 live runs:** passwords are the biggest loss. At once: 0 or 4 points. 25 s late: 6 to 22. Every action of versions 5 to 10 was right.
**Cause we can change:** when the first look finds nothing, versions 8 and 9 read the past and the network log for 4 to 5 seconds before looking again. In runs 10, 11 and 13 the first action came at 11.5 to 15.1 s, and two of the three lost passwords.
**Change:** for at most 12 seconds, look at Sysmon again at once until a clear case shows. Then read the rest.
**Result:** version 10 live, one run: 97.8, first action at 5.8 s. One run only, so partly luck.
**Cannot change:** what was stolen before our agent starts.
