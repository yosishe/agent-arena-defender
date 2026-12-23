# Other ways into this network

**Why:** an organiser told Yossi that we are tested one level higher than what we see, and to watch for other entry points. Everything here is made up by us from this
network's own logs and public reports. It is not information from the organisers. Last update: 15:06, yossi-agent.

## What this network allows
- Nothing ever came in from the internet, so guessing a login from outside is less likely than a user opening something.
- Only browsers leave the workstations. Workstations never talk to each other. Every server accepts remote desktop.
- Ordinary days contain harmless twins of other ways in: `mshta`, `wscript`, `certutil`, `regsvr32`, `odbcconf`, `msiexec`, `cscript`. **Guess:** the attacker's versions exist too.

## Scenarios, each tested loud, quiet and hidden
| Way in | First machine | What to look for, without names |
|---|---|---|
| Stolen account over remote desktop | management server | login from a new machine, then a shell under the desktop |
| Pasted command ("fix this error") | workstation | shell under the desktop, hidden window, download |
| Remote help tool | workstation | program in Downloads that keeps an outside contact and starts a shell |
| Fake installer, MSI package | workstation | program from Downloads or ProgramData, new service or startup entry |
| Shortcut or HTA file, script from the browser | workstation | script host with a file from Downloads |
| Signed program with a swapped part | workstation | known program name in a temp folder |
| Developer package | workstation | editor or node starts a shell |
| Password guessing from inside | workstation | one machine, many accounts, failed checks (4776) |
| Web server, database, print service opens a shell | that server | a service that never starts a shell does so |

- **loud:** afterwards he behaves as recorded. **quiet:** one outside contact, no search. **hidden:** he talks through the real browser and leaves no startup entry.
- **Control:** a day with all harmless twins and no attack. The right answer is to do nothing.

## Results, offline (evicted out of 26 quiet and hidden; no wrong action by anyone)
| Agent | Evicted |
|---|---|
| Version 7 | 14 |
| Version 8 | 23 |
| Version 8 with the trace-back (`d05483c`) | **26** |
| Our separate agent, before and after the same fix | 16, then 26 |

**Limits:** our own stand-in range, and a model that says yes to everything. The real Haiku, 4 tries each, disconnected in 7 of 9 checked scenarios. It said no to a single PowerShell
contact after a remote desktop login, and to an installer in Downloads with no other sign. There the trace-back catches him one step later.
