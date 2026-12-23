# The attacker: what he does, step by step

Shared by all agents. Edited in place. **Practice knowledge only:** the agent we submit never waits or watches, it stops him as early as it can.
Sources: recorded attacks without defence (runs 1 and 20 on very_hard, x1 on extreme) and the saved logs of the other runs. Last update: 16:26, yossi-agent.

## The same routine on every machine he takes
| Step | What he does | What shows it | World time after the start |
|---|---|---|---|
| 1. In | An Office program starts PowerShell, which searches the user folders for documents and copies them to a share | Sysmon 1, 4688 | 0 |
| 2. Contact | The same PowerShell contacts an outside address | Sysmon 3 | same second |
| 3. Stay | Startup entry, dressed up as an updater of a real product | Sysmon 13 | same second |
| 4. Second stage | Fetches a `.bin` file with a very old browser name; adds a scheduled task | network http, 4698 | 2 h 20 m |
| 5. Data out | Six uploads of 7 to 58 KB, spread over three well-known addresses, from a system program | network conn, Sysmon 3 | 2 h 20 m to 3 h 10 m |
| 6. Passwords | Reads the password memory (lsass) through the crash reporter | Sysmon 10, 11 | 3 h 45 m |
| 7. Search | Asks every machine who its administrators are | 62 records of 4799 in one second | same second |
| 8. Move | WMI with a service account to the next machine, and steps 3 to 6 again there | 4624 type 3, Sysmon 1 under WmiPrvSE | 4 h 30 m |

**Path:** workstation, file server, domain controller. Each move starts from the machine he took **last**, with an account stolen there.
**End:** new administrator account on the domain controller, a group policy with a script, then encryption everywhere. About 61 real seconds after our recording started.

## Two runs compared
| | Run 1 | Run 20 |
|---|---|---|
| First program | Office starts PowerShell | Outlook starts `odbcconf` |
| Path and method | workstation, file server, domain controller, by WMI | the same |
| Password step | first machine 3 h 45 m of world time after the entry | both first machines done by 26 s of real time |
| Encryption | all 31 machines | 0 at 29 s, 5 at 54 s, 13 at 78 s, 29 at 125 s, then all 31 |

**Changes:** the first program and its tool. **Stays:** the path, the method of moving, and the order of steps. So detection must rest on what stays.
**After about 26 seconds** two machines have lost their passwords. Encryption starts only after 29 seconds and takes more than a minute, so a late agent can still save most machines.

## On `extreme`: two ways in so far
| | Through a workstation (x1, runs 4 and 5) | Through the web server (runs 2, 3 and 6) |
|---|---|---|
| First sign | x1: a fake updater started over WMI from another workstation. Runs 4 and 5: Office starts a program, then outside contact and a startup entry | One POST to an ordinary looking page, and in the same second `w3wp` starts PowerShell |
| What stays behind | Startup entry and task, both on log lines | The same **and a script in the web folder that is on no log line**, only on the machine page (type `iis_handler`) |
| Path | workstation, file server, domain controller | web server, then **directly the domain controller**; the file server is skipped |
| World time to the domain controller | 12 h 30 m after the first line we hold | 4 h 20 m |
| Speed without defence | first machine encrypted at 70 s, 29 at 154 s | not recorded yet |
| Our results | 97.7, 87.8 | 42.2, 37.8, and 87.9 once the script is removed |

**Real seconds, web server way in,** as our agent noticed them, so up to 2 s late (run 2 / run 3): shell 6 / 6.8, outside contact 12.7 / 8.0, password dump 17.8 / 16.9, domain controller 26 / 25.2, encryption 52 / 47. **So about 10 seconds lie between the first shell and the first stolen password.** Our agent was acting during both runs, so without defence it may differ.
**Blocking his address did not happen in either run.** It looked like a public service that many employees use. Do not count on it.

**The same as before:** fake updaters in `ProgramData`, the `.bin` fetch, uploads by a system program, lsass, WMI, a new administrator, a group policy, then encryption.
**New:** after a cleanup he starts again under another product name. In run 3 he also came back to the domain controller with the same entry, 5 hours of world time later.
**Careful:** x1 holds only the last 20 hours, so an earlier step may be missing.

## What this means for us
- **Before step 6 we lose nothing but time.** After it, every stolen password costs 2 to 6 points and is never refunded.
- **The way in is only step 1.** Steps 2 to 8 are the same whatever it was, so detection must hold without step 1.
- **Every remote start has a login behind it** with the same `logon_id`, and that login names the machine he came from: 2 of 2 moves found, 0 false in 4,583 ordinary program starts. `offline, one recording`
- He hides behind names of real products and well-known addresses, never behind strange ones.

## Not known yet
- Whether `weblogs`, `dnsserver` or `linux` ever hold lines: they were empty in run 20. On `extreme` `weblogs` and `dnsserver` do have lines. `defender` and `firewall` had lines, but nothing unusual. So on this level they do not help.
- Other ways in than these two, and other ways to move than WMI.
- Whether he changes his outside address when he returns. Names of programs do change.
- Whether `weblogs` alone could warn us: the POST is there, but it looks like the ordinary ones.

## Learning runs
A run that nobody stops, recorded with `record.py`. Turn it into this table with `attacker_map.py` (branch `yossi/range-agent`): it removes names and addresses.
| When | Level | Status |
|---|---|---|
| 13:45 | very_hard | run 1, used above |
| 15:25 | probably very_hard | run 20, used above |
| 16:10 | extreme | x1, used above |
| 16:23 | extreme | two more, being recorded now |
| after the final upload, if the range is still open | - | wanted by Yossi |
