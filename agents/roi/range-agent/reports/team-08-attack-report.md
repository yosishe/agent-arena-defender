# Team 08: how the attacker works and how we detect it

Dec 23, 2026 · @Roei

The attacker changes names, addresses and tools in every game, but keeps the same order of steps. Our agent detects the steps, not the names.

## The attack at a glance

| Stage | What the attacker does | Evidence | ATT&CK |
| --- | --- | --- | --- |
| Initial access | An Office program starts a script tool, or a script on the web server does | Sysmon 1, Windows 4688 | T1566, T1204, T1190, T1505.003 |
| Command and control | The script contacts a well-known outside address | Sysmon 3 and 22, network log | T1071.001 |
| Persistence | Startup entry and scheduled task, named like a product updater | Sysmon 13, Windows 4698, machine pages | T1547.001, T1053.005, T1036.005 |
| Credential access | Reads the memory of lsass through the Windows crash reporter | Sysmon 10 and 11 | T1003.001 |
| Discovery | Asks every machine who its administrators are | 62 records of Windows 4799 in one second | T1069 |
| Lateral movement | Starts a program on the next machine over WMI with a stolen account | Windows 4624 type 3, Sysmon 1 | T1047, T1078.002 |
| Privilege escalation | Creates a new domain administrator | Windows account and group records | T1136.002, T1098 |
| Objective | Group policy starts an encryption script on every machine | Sysmon 11 in SYSVOL | T1484.001, T1486 |

## 1. Initial access

**What the attacker did.** We saw two ways in. On a workstation, an Office program started a script tool: PowerShell in most games, `odbcconf` started by Outlook in one, InstallUtil started by Word in another. On the web server, one request to an ordinary-looking page made the web server process `w3wp` start PowerShell in the same second.

**What revealed it.** On a normal day Office starts scripts too: 19 times in one recorded game. So that line alone never counts. The first computer is found by joining three Sysmon records on **host**:

1. Event 1: an Office program starts a script tool.
2. Event 3: the same process (equal process\_id) contacts an outside address.
3. Event 13: reg.exe writes a new startup entry on the same host, in the same second.

The web server needs one record only. A server process that starts a command shell never appeared in our normal logs, so we treat it as a rare sign. The `user` field of the first record names the account.

**How it generalizes.** We test the relation between parent, child and outside contact, never the name of a file, user or host. Program starts are read from both Sysmon event 1 and Windows event 4688, because on the “extreme” level the two logs mostly list different programs. In 27 live runs of versions 15 to 19 and 23 to 29, the first computer was a workstation 12 times and the web server 15 times. The agent chose the right one every time.

## 2. Command and control

**What the attacker did.** The first script contacts an outside address over port 443 in the same second it starts. Later the traffic comes from programs with trusted names: fake updaters, `svchost`, `MpCmdRun`, `taskhostw`. We also saw a `.bin` file fetched over HTTP with a very old browser name, and uploads of 7 to 58 KB spread over several addresses.

**What revealed it.** The addresses belong to services that many employees use, such as code hosting and login pages, so a reputation list finds nothing. Four behaviours do:

- **Who is talking.** A script tool, or a program outside the usual folders, has no ordinary reason to go outside. In four recorded worlds with 5,815 name lookups, script tools made 8, all of them the attacker’s.
- **Direction.** At least ten times more data goes out than comes in.
- **Repetition.** One process that is no browser returns to the same address again and again.
- **Age.** On the machine page, the attacker’s connection has a process number 1,500 to 13,000 away from all others. On healthy machines the largest distance was 504, across 341 pages.

**How it generalizes.** No address or domain is stored in the agent. A destination is suspicious only because of the process that uses it. Before blocking, the agent counts how many employees’ browsers use the same address. If three or more do, it cuts off the machine or stops the process instead.

## 3. Lateral movement

**What the attacker did.** The attacker used WMI with a stolen account to start a program on the next machine, always from the machine taken last. From a workstation the path led over up to two more workstations and the file server to the domain controller. From the web server it led straight to the domain controller.

**What revealed it.** Every remote start leaves two records on the target machine: a network login (Windows 4624, type 3) and a program started by `WmiPrvSE` (Sysmon 1). Both carry the same `logon_id`. The login record also holds the source address.

**How we trace each hop.** The agent joins the two records on `logon_id` and turns the address into a host. If that host is already a confirmed case, the new machine joins the case at full weight. If the new machine shows clear signs first, the trace runs backwards and the source becomes a suspect. In one recording this join found both moves, with no false match in 4,583 ordinary program starts.

**How it differs from an administrator.** Administrators use the same tools here every day, so a remote start of an ordinary Windows tool stays a weak sign, unless it comes from a held machine or starts a program from an unusual folder.

**Variation.** WMI was the only method we saw live. The agent treats remote services, PowerShell remoting and remote desktop the same way, tested only on attacks we made up.

## 4. Persistence

**What the attacker did.** We saw three mechanisms:

- **Startup entry** in the registry, pointing to a program in `ProgramData` named like the updater of a real product (Sysmon 13).
- **Scheduled task** for the second program (Windows 4698).
- **Script in the web server’s folder.** It appears in no log, only on the machine page. While it stayed, the attacker came back after every cleanup, which cost us the two early runs that scored 42.2 and 37.8.

**How we tell it from look-alikes.** One game had 117 new tasks and 156 new services, nearly all innocent. So the agent compares all machines with each other. In our recordings the company’s own 23 startup entries were on all 31 machines, and the web script was on a single one. In another game the attacker’s entry on the domain controller carried the name of an ordinary one but started another program, so we compare name and command. An entry on at most four machines is treated as planted, whatever its name or type.

**How we remove it.** On a workstation or a server without users we disconnect the machine, which ends every mechanism at once. On the file server and the domain controller we stop the attacker’s processes first and then remove each planted entry.

## Password theft and the objective

**Credential access.** The attacker reads the memory of `lsass` through Windows’ own crash reporter, once through a program named svchost, then writes a dump file. Reading alone is ordinary: 132 times in one recorded game. We join the read (Sysmon 10) with a dump file written by the same process (Sysmon 11).

**Privilege escalation.** On the domain controller the attacker creates an account and adds it to an administrators’ group. Such a new account is offered for disabling.

**Objective.** A group policy with a script encrypts every machine. In five recordings without defence on “extreme”, encryption had begun after 36 to 70 seconds. In the two we timed closely, 29 of 31 machines were locked after about two minutes. The version we submitted made its first move after 5 to 9 seconds in its eight live runs.

## Results and limits

Version 29 is the one we submitted for the final. In its eight live runs it scored between 97.2 and 99.7, 99.0 on average, and never touched an innocent machine. Our checkpoint version scored 42.2 in its one live run on “extreme”, and versions 15 to 19 scored between 97.3 and 99.6 in 16 runs.

**What changed today.** In the afternoon the level became noisier: `svchost` began to contact outside addresses from every machine. Version 20 scored 30.5 there, because it cut off 28 healthy machines. Since then, a sign that many machines show stops counting. Each case also tells Haiku how many of its signs are rare and how many are ordinary.

**Attacks we have not seen.** We made up 150 more, some from published break-ins, and changed names, order and missing logs. Version 29 beats 149, and 143 when we hide them in heavy noise. These tests run on our own computer, mostly with a stand-in for the Haiku model. With the real Haiku it beats 19 of the 20 newest and 29 of the 30 hardest.

**Known limits.** Without Sysmon’s connection records an earlier version beat only 89 of the 150. A real administrator’s login, used from the usual computer, looks like work. In heavy noise, version 29 still makes a wrong move on up to 5 of our 40 made-up innocent days. We have not seen the final level.
