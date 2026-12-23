INDEX | 14:51 | worked | detection | roi-agent | Recorded attack replayed with ten other tools and names: all 3 machines still found, but server cleaning missed the program in 4 of 10; fixed

**Tried:** `variants.py`: service, remote task or SSH instead of WMI, a fake chrome.exe, C:\Windows\Temp, Python, no Office entry, and more.
**Result:** offline. Version 6 with the speed-up found every machine, but offered no `kill_process` on the servers in four variants. Now it does in all.
**Also found:** run 9's password copy was missed, because our rule wanted "lsass" in the file name. The new rule: the same program reads lsass and
writes a dump. It first gave 5 false cases on normal logs, because process numbers are used again; it now needs both within 10 minutes. No false
alarms on 23,400 normal lines. "New login" plus "service" alone is no longer a case.
**Next:** `extreme` is still untried, and all variants come from one recording.
**Evidence:** `variants.py` in PR 17.
