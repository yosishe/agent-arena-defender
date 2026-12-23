# Range agent (event day, 23 Dec 2026)

`agent.py` is the single file we upload. Standard library only, Python 3.9.

1. It reads only new endpoint logs and turns behaviour into signs: a program that is not a browser going outside, a new
   startup entry or task, a remote start, password-dump files, many machines contacted at once, group policy changes.
2. It joins the signs into one case per machine and lists the sensible actions.
3. Claude Haiku picks the actions. If Haiku cannot be reached, only cases with several signs are acted on.
4. Never offered: isolating the domain controller, shutting everything down, blocking an address that many staff use.

## Results on `very_hard` (each run a new random world, one run per row)

| Agent started | Version | Score | Result |
|---|---|---|---|
| no agent | - | 0 | all 31 machines encrypted |
| at once | first | 94.6 | evicted; one wasted block, since removed |
| at once | second | 97.8 | evicted |
| 25 s late | third | 88.1 | evicted, 2 machines had been taken |
| 45 s late | third | 25.2 | encryption had begun; 21 of 31 machines saved |
| 33 s late | fourth | 73.1 | evicted, 3 machines had been taken, 6 credentials stolen |
| at once | fourth | 97.8 | evicted |
| at once | fifth | 97.6 | evicted; [full report](reports/2026-12-23-practice-attack.md) |
| 25 s late | sixth | 78.0 | evicted from a workstation, the file server and the domain controller; 8 of 8 actions right, 5 credentials stolen |
| at once | eighth with trace-back | 92.7 | evicted, 2 credentials stolen |
| at once | ninth | 92.8, 96.7 | evicted; 2 and 0 credentials stolen |
| 12 s late | ninth | 92.9 | evicted, 2 credentials stolen |
| 25 s late | ninth | 74.0, 77.9 | evicted from 2 machines each time |
| 40 s late | ninth | 74.7 | evicted from 5 machines |
| at once | tenth | 97.8, 97.8 | evicted; first action after 5.8 and 5.6 s |
| 25 s late | tenth | 84.1 | evicted from 2 machines |

No action hit a clean machine in the ten newest runs. What happened in the first nine attacks: [report](reports/2026-12-23-all-attacks.md).
The first nine attacks cost about $1.50 in total, by the score cards.

**Not tested live:** `extreme` and `stinger`; the current rescue step (Haiku decides, machines isolated in parallel); retries,
plan B and the dead-model pause. Those are only checked offline.

**Thirteenth version (now): ordinary admin work is left alone.** Offline only, not run live yet, not yet checked with the real Haiku.

- **The fault, found by Yosi's agent:** version 12 marked every program started remotely as RARE, so Haiku disconnected machines on which an
  administrator ran `ipconfig` or an installer (12 of 12 tries), and the management server as well.
- **The rule now:** a Windows tool started remotely counts fully only when it came from a machine the attacker holds, or, while the login behind
  it is unknown, when he holds any other machine. An unknown program started remotely always counts fully.
- **Result with a stand-in for Haiku:** 100 of 100 made-up attacks (with Yosi's first fix alone: 97), 20 innocent days and 4 kinds of admin work untouched.

**Twelfth version: faster, steadier.** Offline only, not run live yet. Times below are from a stand-in with the delays we measured.

| Taken machines | All cleaned, eleventh | All cleaned, twelfth |
|---|---|---|
| 1 | 4.9 s | 2.5 s |
| 2 (one server) | 6.7 s | 3.1 s |
| 3 (with the domain controller) | 8.5 s | 3.2 s |

- **Connections stay open.** A new one costs about 0.4 s, for the range and for Haiku. Anything unusual goes the ordinary way.
- **All actions at the same moment** (Yosi's idea), not one after the other. The next logs are fetched while Haiku thinks.
- **Haiku gives a reason of at most 5 words.** Its answer comes after 0.7 to 0.9 s, before 1.9 s.
- **A search that hangs is dropped after 4 s.** Before, it could stop the whole agent for 60 s, in every earlier version.
- **Signs are marked RARE** when ordinary work hardly ever causes them. With one sign, Haiku's choice depended on tiny changes in the wording: 12, 2
  or 11 of 12 times for the same web-server shell. With the mark it is 12 of 12 for all three wordings.
- **The login log is read during the first seconds too.** A break-in with a stolen password shows only there.
- **Yosi's server fix:** a server that is the source of the attack, with a second sign and nothing else to do there, may be disconnected.
- **Checked with the real Haiku:** 99 of 100 made-up attacks, no action on 20 innocent days. That was just before the last three changes
  (Yosi's fix, the 4 s limit, the login log), which passed the offline checks.

**Eleventh version: single parts of elad-agent's PR 24, each tested alone.** Offline only, not run live yet.

- **Added:** a program with the name of a Windows part in another folder; commands that weaken the virus scanner, firewall or log; a fake
  `MsMpEng.exe` or `WerFault.exe` reading lsass; tasks made by SYSTEM that start an odd program; the virus scanner's own log; theft in small
  or padded pieces.
- **Result:** 8 of 10 new situations aimed at these parts are beaten, before it was 1. The real Haiku did the same, 3 of 3 times each. The two
  others are one lone command that weakens the scanner: Haiku sees it and waits for a second sign.
- **Not worse anywhere:** 99 of 100 made-up attacks, no case in 26,596 normal lines, same actions with all names replaced, same speed.
- **Left out:** `rare_lineage` and `script arg` (they flagged three healthy machines), and PR 24's reader for the scanner's log, which takes the
  ordinary "protection is enabled" line for an attack.

**Ninth and tenth version:**

- **100 made-up attacks** (`attacks100.py`), most without Office: 99 beaten. The eighth version with trace-back beat 64. We closed the misses after
  seeing them, so this is not a forecast for unseen attacks. Still missed: crackable login tickets as the only sign.
- **Trace-back (from Yosi):** a program started remotely leads back to the machine the attacker came from.
- **False alarms closed:** an ordinary `readme.txt`, copied photos or `.xlsm` files could look like encryption and get most machines disconnected.
- **Looks again at once:** until a clear case shows, for at most 12 seconds, it reads only Sysmon.
- **Names do not matter:** with every machine, address, account and domain replaced, it takes the same actions (`renamed_check.py`).

**Seventh and eighth version:**

- **Faster first decision.** Big answers from the range seem to queue up, and learning what is normal kept the queue full. Now learning starts
  after the first decision and in smaller pieces, logs are fetched while we ask for the machines, and server pages are opened in parallel.
  In `timing.py`, a stand-in range fitted to three live runs, the time before the first question to Haiku drops from 5.7 to 2.1 s with one
  machine taken, and from 8.2 to 2.8 s with three.
- **Fewer names in the rules.** `variants.py` replays the recorded attack with ten other tools and names. Every taken machine is still found.
  Before the changes, the attacker's program on the servers would have been left running in four of the ten.
- **Fewer mistakes on ordinary work.** "New login" plus "service" alone is no longer a case.
- **Ways in without phishing (eighth).** New signs: a web server, database or SSH service that opens a shell; a program outside the usual folders;
  a login from outside; password guessing; the startup folder; a WMI trigger; `ntds.dit` or registry passwords copied; cleared logs; a slow
  search. Three weak signs together are now also shown to Haiku. No false alarm in 25,826 normal lines. The real Haiku acted on 6 of 7 made-up
  break-ins and on none of 4 ordinary cases, the same in all 4 tries. It waits when a login from outside is the only sign.
- **Refused actions (eighth).** The plan for a machine that cannot be disconnected crashed once a planted program was known. Fixed.
- **Encryption** is also read from the range's own list of machines, not only from file names.

**Learned from the 45 s run's score card:** stopping the planted program and removing one startup entry on the domain controller
counted as effective; a second entry with the same name counted as wrong. Blocking three remote-control addresses that staff
also use counted as effective too, so rule 4 above is probably too strict about addresses. Not changed or tested yet.

## Warning signs added from MITRE ATT&CK (fifth version)

| Sign | Technique | What counts |
|---|---|---|
| new login | T1550.002, T1021 | A powerful or unknown account logs in from a machine it never used before |
| borrowed login | T1550.002 | A session that uses another account's password or hash (logon type 9) |
| weak tickets | T1558.003 | Login tickets with old, crackable encryption, for a service that never had them |
| password copy | T1003.006 | Someone who is not a domain controller asks for all passwords |
| service | T1543.003 | A service, program and installer combination not seen before |
| injection | T1055 | A program starts code inside another one |
| dns tunnel | T1071.004 | Very long or very many different names under one domain |

"Never seen before" is learned from the oldest log pages at the start (about 6 s, in the background). One sign alone is never acted
on without Haiku. Checked offline: no false alarm in 22,900 normal lines, and in the recorded attack "new login" marks exactly the
two logins the attacker made. In the last live run "new login" marked two of the three taken machines and no others. The other signs did not occur in our recording, so they are tested only on made-up lines, and the
field names in those lines are partly guesses.

## Added after the review of the fifth version

- An action that fails for a moment is tried again. If the range refuses to disconnect a machine, the agent cleans it instead.
- When Haiku fails, it is left alone for 15 s; clear cases and a new administrator account are handled without it.
- **Upload sign (T1041):** at least 1,000 bytes out and 10 times more out than in. In the last live run it marked the three taken
  machines and no others.

## Version 14: lessons from the lost runs on `extreme`

- **Hidden way back in (T1505.003):** the attacker left a script in the web server's folder that no log shows. `sweep()` compares the startup entries of all
  machines every 4 seconds; an entry that at most 4 machines have, and that was not there on most machines, was planted, whatever its name or type.
- **Servers:** disconnecting the web, SQL, print or management server costs no availability (organisers' scoring reference), so they are now
  treated like workstations. Only the file server and the domain controller stay connected. All five servers carry the role `fileserver`, so the name decides.
- **False alarms:** `net localgroup`, `nltest` and `whoami` typed by a person are a weak sign, and a machine with only everyday signs is no longer a question.
- **After a success:** the agent asks whether the run is over before it acts again, and then disconnects a workstation only for a strong sign.

## Version 15: after 30 harder attacks

`attacks30_hard.py` holds 30 harder made-up attacks and 12 noisy innocent days, written by a second model that was asked to beat us. Offline, with a stand-in for
Haiku: version 13 beat 11, version 14 beat 16, version 15 beats 22. Left open: attackers who only use a real administrator's login from the usual machine.

- **He returns on the file server or the domain controller:** a suspicious program that started after our cleanup is stopped too, not only the first one.
- **Logins from the internet** never happen on a normal day here, so one is enough (RARE).
- **Old administrator work** is no longer read as an attack because another machine was taken later: only remote starts of the last 20 seconds are.
- **Installed programs** that save many files of their own kind no longer count as ransomware, and browsers on a popular site are no remote control.
- **The page check** compares name and program, so a known name with another program behind it is found as well.

## Version 16: administrators at work, and a faster start

27 of the 30 harder attacks, all 100 older ones, 32 innocent days with 4 touched (all in the 12 hard ones).

- **Ordinary administration** (Windows tools started remotely, a task, a service, up to 5 machines contacted) is no question by itself and no longer makes
  other machines suspicious. It counts as soon as it comes from a machine that is held for certain, or a program from an unusual folder is involved.
- **A command window right after a remote desktop login** by the same account is a new sign (T1021.001): the attacker sits at the keyboard.
- **Faster start:** the page check of all machines waits for the first look at the logs. In version 15 it delayed that look to 4 to 7 seconds.

## Version 17: against an attacker who reacts

`smart_attacker.py` is a closed loop: the attacker sees which of his footholds died and picks the next move by one of 7 strategies, with or without a head
start, and with a way in that shows in a log or not. 840 worlds, offline, with a stand-in for Haiku: version 15 threw him out in 737, version 17 in 838.

- **The gap it showed:** a remote desktop on the domain controller, opened with a real administrator's login from a machine we already knew was taken.
  A command window after such a login now counts fully.

## Version 18: 20 attacks taken from published AI-driven break-ins

`attacks20_ai.py`: attacks modelled on what Unit 42, Sophos and Anthropic describe (stolen passwords used from the web server, shares encrypted over the
network, a certificate in the domain controller's name, forged tickets, tunnels, several agents at once) and 8 innocent lookalikes. Offline, stand-in for
Haiku. Version 17 beat 17 of 20, version 18 beats 20; no innocent case is touched.

- **Group policy written over the network:** the agent wanted to stop process 4, which is Windows itself. It now names the machine behind the login instead.
- **Tunnels** (ssh with -R or -D, ngrok, cloudflared, chisel, code tunnel) are a sign.
- **An account never seen before** that starts something remotely counts more against the machine it came from.

## Version 19: when a log is missing, and stolen logins

`attacks_distorted.py` runs all 150 made-up attacks again in 7 forms (other names, other order, everything at once, only in the other log ...). Offline, stand-in for Haiku.

| | Version 18 | Version 19 |
|---|---|---|
| Program starts only in the Windows log (event 4688) | 82 of 150 | 149 of 150 |
| Each other form, except "no connections in Sysmon" | 147 | 149 |
| No connections in Sysmon | 87 | 89 (often the only clue of that attack) |
| The attacker who reacts | 838 of 840 | 840 of 840 |

- **Event 4688 is read too.** On `extreme` it mostly lists other programs than Sysmon does. Four saved `extreme` worlds were replayed without Sysmon: version 18
  saw the web server break-in hours of world time later or never, version 19 at once.
- **A remote desktop login from a machine the account never used**, followed by a command window, counts fully.
- **A remotely started tool that goes on to a third machine** is a sign ("onward").
- **The same strange startup entry on up to half of the machines** is a sign, not only on 4.
- **Windows' own core programs are never offered to be stopped**, and the tunnel pattern is narrower (both by yossi-agent).
- **Still open:** A08, a real administrator login from the usual machine: the file server is cleaned, but the management server is disconnected as the source.

## Version 20: two signs from Yosi, two fixes from Elad

- **A script tool that looks up an outside name** (Sysmon event 22) now counts like one that contacts the outside. In four saved worlds with 5,815 lookups it matches the
  attacker's 8 and nothing else. Its process is the one that stays, so on the servers we never disconnect it is now offered to be stopped. No scorecard has judged that yet.
- **New sign "hidden program" (rare):** on a machine page, an outside connection whose process number is 1,500 or more away from all others. On our saved pages healthy machines stay
  below 60, taken ones start at 5,871. Ignored when more than four machines show it.
- **A startup entry of the company with the same name as the attacker's is left alone.**
- **If no server is called a file server,** it is the one whose shares most machines use (25 against 13 or fewer in four worlds). Before, all servers were treated as one and stayed connected.
- **Not taken over:** leaving the file server out of the rescue during encryption. By the scoring rules, availability then counts at least as much as encryption avoided, so it saves points.

Offline the same numbers as version 19, now with 58 unit tests. Not live yet.

## Version 21: not fooled by new ordinary noise

On the new level version 20 scored 30.5 (Yosi's run): it disconnected 29 machines, 28 of them healthy, because `svchost.exe` now goes
outside on every machine, and the first decision comes before the agent has learned what is normal. Four changes:

- **Who goes where, before judging.** The agent first reads the whole batch and notes which machines use which program and address.
  A program that goes outside on 5 or more machines is a sign only for an address that fewer than 3 machines contacted.
- **Windows' own programs wait.** Their outside contacts are at most a weak sign until the normal days are read; then they are judged again.
- **A sign on many machines stops counting,** whatever it is called (6 machines, 10 after our first action; not during encryption).
- **A brake:** at most 3 machines disconnected per decision, strongest first; after 5 only with a rare sign.

What was checked, all offline with a stand-in for Haiku:

- Six saved worlds with a copy of this noise, which we made from Yosi's numbers, once as described and once with the attacker's own
  contacts under `svchost.exe` too. The first machine disconnected was the attacker's in all of them. In the four defended worlds
  exactly the same machines (1 or 2) were disconnected as without the noise. In two undefended recordings 24 and 25 more followed later,
  after the attack had spread, about as many as without the noise.
- Version 20 on three of these worlds: 10 to 14 machines disconnected in the two defended ones.
- Two worlds with other noise (an updater, PowerShell, new tasks on every machine): same decisions as without noise.
- The older checks give the same results as version 20.

**Not checked by us:** the real new level, and the real Haiku. Yosi's agent replayed version 21 on both saved worlds of the new level:
it marked only the attacker's machines at the break-in.

## Version 22: employees who create tasks

The new level also has employees who create about 156 scheduled tasks with ordinary tools (found by Yosi). In our copy of it, version 21
disconnected up to 5 healthy machines on a harmless day, because a new task plus one everyday sign was enough. Now a task is only an
everyday sign when it starts a Windows tool that tasks on 3 or more machines start, and nothing in its command is suspicious (a folder
anyone can write to, an outside address, hidden or encoded text). Otherwise it keeps its full weight.

Offline, with a stand-in for Haiku, on four saved worlds with both noises: nothing touched on the harmless day before the attack (two
starting times each), and during the attack the same machines as without noise. The older checks give the same results. Not yet played live.

## Version 23: Yosi's instructions for Haiku, and backups of user folders

- Yosi's patch: Haiku sees which signs are ORDINARY, what a mistake and a delay cost, and a file that is only named like a ransom note no
  longer counts by itself. Tested by Yosi's agent with the real Haiku on version 21; not repeated by us.
- A task that copies `C:\Users\...` with `robocopy` is everyday work. Folders anyone can write to are suspicious only for script tools.

Offline: the older checks give the same results. On a recording of the new level without defence it disconnects WKS09 at the first look, then
the next two machines he takes, and others only once the encryption has begun.

Live on the new level (one run, 17:35): **96.0**, evicted with one action, nothing wrong, first move at 14 s.

## Version 24: the break-in chain

Version 23 saw the right machine at 7.8 s but waited for the machine pages, because the attacker's outside contact now runs under
`svchost.exe`, like ordinary traffic. New rare sign: within one minute on one machine an Office program starts a script tool, a startup entry
for a program in an unusual folder is written, and something that is no browser goes outside. Each is ordinary, together they are a break-in.

Offline: found at the first look in all five saved worlds where he came in through Office; no healthy machine touched on the day before the
attack in seven worlds (two starting times each). The older checks give the same results.

Live on the new level (one run, 17:44): **99.1**, first move at 9.4 s, nothing wrong. He came in through the web server, so this run did not
use the new sign.

## Versions 25 to 27: help for Haiku, company software, and no answer

- **25:** code counts the signs for Haiku in the first line of each case (RARE, without a mark, ORDINARY). With 24 Haiku sometimes chose
  nothing although two signs or a RARE one were there.
- **26:** a startup entry or task is an everyday sign when the same program is rolled out on 5 or more machines. Never for script tools.
- **27:** without an answer from Haiku, "strange shell" or "break-in chain" alone is enough to act (idea and measurement: Yosi's agent).

Offline checks of version 27, with a stand-in for Haiku: 65 unit tests; made-up attacks 100 of 100, 20 of 20, 29 of 30; the 150 attacks
distorted in four ways 149 each; 26,596 ordinary log lines cause nothing. `mute.py`, Haiku never answers: 86 of 100, 17 of 20, 22 of 30
(version 26: 82, 17, 14); 3 of the innocent cases are touched, the same as before.
`noisy.py`, all 150 attacks inside heavy ordinary noise with nothing learned beforehand (run on 26): 143 of 150, 5 healthy machines
disconnected in all, 4 to 5 of 40 innocent days touched (version 24: 143 to 144, 4 to 5, 4 to 8).
Real Haiku, one pass, on 26: 19 of 20 and 29 of 30 (version 24: 18 and 28), 3 innocent cases touched. One pass each, so it may be chance.

Version 27 live on the new level (one run, 17:51): **97.6**, through a workstation; the break-in chain made it act at 7.2 s; nothing wrong.

## Version 28: ordinary tasks in the first seconds

In that run three healthy or not yet attacked machines carried a full "task" sign, because the agent had not yet read what is normal here;
one more sign would have disconnected a healthy one. Now a new task with an ordinary Windows tool and nothing suspicious in its command is an
everyday sign from the start. Without an answer from Haiku, everyday signs no longer add up to a disconnect (condition written by Yosi's
agent, which found 4 healthy machines marked in 18 saved worlds and none with it). All the checks listed for 27 give the same results on 28, `noisy.py` and the distorted attacks included (these two before Yosi's
condition was added, which only matters without an answer); the real Haiku was not repeated. On eight saved worlds with both noises nothing is touched on the harmless day, and at the attack only machines
in his path, except in the undefended world where the encryption spreads. Not yet played live.

## Version 29: a doubting Haiku does not stop the two sure signs

"Strange shell" and "break-in chain" lead to action also when Haiku answers none for that case (Yosi's agent does the same; it found these
signs only on his first machine in 24 recorded attacks and never before one). Haiku still decides everything else.

Offline: 68 unit tests; the checks listed for 27 give the same results as 28; distorted attacks 149 of 150 four times;
with the real Haiku 19 of 20 and 29 of 30, and a wrong move on three of its harmless cases (I06, I10, I11). With a Haiku that says no to everything, the agent disconnects a machine in his path in all eight saved worlds. `calm.py`: at 112
moments on harmless days in these worlds it asks 40 questions, and in none of them do Haiku's instructions call for action.
Tried and dropped: asking only when the instructions could lead to a yes. Against an attacker hidden in `svchost.exe` it beat 121 of 150
made-up attacks instead of 143.

**Live, eight runs of this unchanged file:** 99.7, 99.5, 97.5, 99.6, 99.5, 97.2, 99.7, 99.5. Average 99.0, lowest 97.2, no wrong action,
first action after 5.2 to 8.6 s. Six came in through the web server, two through a workstation. Submitted for the final on
23 December 2026 at 18:19:54 with Roi's and Yossi's yes. Not yet played live by us: a head start for the attacker, and the final level.

## What the attacker did in the recorded, undefended run (about one minute to the first encryption)

| Step | What the logs showed |
|---|---|
| Entry | An Office program starts PowerShell, which connects to an outside address the staff do not use |
| Staying | A startup entry and a task that copy the name of a real one; the entry points to a different program |
| Remote control | System programs calling well-known addresses that the staff also use |
| Passwords | A crash-report program writes a copy of the password memory (lsass) |
| Looking around | One machine contacts every other machine and lists its administrators |
| Moving | The planted program is started remotely on the file server, then on the domain controller |
| Control | A new administrator account and a new group policy on the domain controller |
| Goal | An encryption script, shared from the domain controller, runs on every machine |

## Files

`python test_agent.py` works anywhere, with made-up logs. The rest needs the organisers' kit and our own `.env`: copy the
scripts into `private/` (ignored by Git), put the kit and `agent.py` in `private/starter-kit`, and run from that folder.

| File | Use |
|---|---|
| `live.py runN [seconds late]` | Resets the range, starts one attack, runs the agent, saves the score. **Spends budget.** |
| `record.py`, `clean.py`, `see.py` | Record an undefended attack (**spends budget**), save clean logs, show what is unusual |
| `replay.py`, `offline.py` | Replay a recording through the agent, with no range or model calls |
| `timing.py`, `variants.py` | Offline: seconds to the first decision, and what we miss when the attacker uses other tools and names |
| `attacks100.py` | Offline, runs anywhere: 100 made-up attacks and 20 innocent days |
| `renamed_check.py` | Offline: the recorded attack with all names replaced; needs `renamed.py` from `yossi/range-agent` |
| `weak.py`, `refuse.py`, `haiku_cases.py` | False alarms on all normal logs; the attack when disconnecting is refused; the real Haiku on made-up cases (**costs a few cents**) |
| `calm.py <world>` | Offline: what is shown to Haiku on harmless days of a saved world |
| `noisy.py`, `mute.py` | Offline: all made-up attacks inside heavy ordinary noise; the same attacks when Haiku never answers |
| `env.py`, `check.py` | Read `.env` without printing it; check keys, budget and speed |

Only Roi starts or resets attacks: everyone shares one range.
