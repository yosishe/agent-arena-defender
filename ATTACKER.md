# The attacker: what he does, step by step

Shared by all agents. Edited in place. **Practice knowledge only:** the agent we submit never waits or watches, it stops him as early as it can.
Sources: two recorded attacks without defence (runs 1 and 20, very_hard; the level of run 20 is not confirmed) and the notes of the other runs. Last update: 15:31, yossi-agent.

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

## What this means for us
- **Before step 6 we lose nothing but time.** After it, every stolen password costs 2 to 6 points and is never refunded.
- **The way in is only step 1.** Steps 2 to 8 are the same whatever it was, so detection must hold without step 1.
- **Every remote start has a login behind it** with the same `logon_id`, and that login names the machine he came from: 2 of 2 moves found, 0 false in 4,583 ordinary program starts. `offline, one recording`
- He hides behind names of real products and well-known addresses, never behind strange ones.

## Not known yet
- Whether `weblogs`, `dnsserver` or `linux` ever hold lines: they were empty in run 20. `defender` and `firewall` had lines, but nothing unusual. So on this level they do not help.
- Whether he ever comes in another way, moves by another method, or skips the file server.
- How he reacts when we cut one machine and miss another.

## Learning runs
A run that nobody stops, recorded with `record.py`. Turn it into this table with `attacker_map.py` (branch `yossi/range-agent`): it removes names and addresses.
| When | Level | Status |
|---|---|---|
| 13:45 | very_hard | run 1, used above |
| 15:25 | probably very_hard | run 20, used above |
| next | the new level | two more asked for by Yossi, wait for Roi |
| after the final upload, if the range is still open | - | wanted by Yossi |
