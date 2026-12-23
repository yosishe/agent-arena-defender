# Practice attack report, 23 December 2026

Computer names, account names and the attacker's address are left out, because this repository is public.

## Summary

An attacker took over one employee computer through an Excel document. Our agent disconnected it about 8 seconds after starting.
No other computer was touched, no passwords were stolen and nothing was encrypted.

**Score: 97.6 out of 100**, on the "very hard" practice level, at about 14:21. The agent took one action, and it was correct.

## What the attacker did

Everything happened on one computer. Times are the simulation's own clock, which runs much faster than real time.

| Time | What happened | What the logs show | ATT&CK |
|---|---|---|---|
| 12:58:00 | Got in | Excel started a hidden PowerShell script under an employee's account | T1204.002, T1059.001 |
| 12:58:00 | Went after documents | The script's command copies every Word, Excel and PDF file from an executive's folder to a hidden network share | T1005, T1074.002 |
| 12:58:00 | Contacted its own server | The script connected to an outside address no other computer used | T1071.001 |
| 12:58:00 | Made sure it could stay | A new startup entry, named like a licensing tool, runs a fake Adobe updater | T1547.001, T1036.005 |
| 14:37:13 | Downloaded its second part | PowerShell, now with full system rights, fetched a file through a Google storage address | T1105 |
| 14:37 to 15:25 | Kept in touch and sent data out | A program using the name of a Chrome component made 6 connections to Google and Microsoft addresses, sending about 233 KB | T1071.001, T1041 |

The last two steps show how it hides: the addresses are ones employees use every day, so the address alone looks innocent.

## How it was detected

Three different warning signs appeared together on the same computer. One alone could be ordinary work; all three together mean
an attack.

| Warning sign | What the agent saw | Why it matters |
|---|---|---|
| Office script | Excel started PowerShell | Sometimes normal, so it counts only a little |
| Outside connection | PowerShell, not a browser, contacted an outside address | In our normal logs, only browsers do this |
| New startup entry | A program was set to run at every login | Attackers use this to survive a restart |

Our code collected the signs into one case and offered one action: disconnect the computer. Claude Haiku read the case and
approved it. Its reason was: "Three distinct attack signs fit together: excel-launched PowerShell copying executive files to a
share, non-browser outbound connection, and a new startup persistence entry."

The seven signs added from MITRE ATT&CK played no part. The attack was stopped before it reached the steps they look for.

## How our agent responded

It cut the infected computer off from the network with one action. These are real seconds, counted from the agent's start:

1. **0 to 5 seconds:** read the newest logs from all 31 computers and built the case.
2. **7.1 seconds:** Haiku had made its decision, which took 2.2 seconds.
3. **8.2 seconds:** the computer was disconnected, so the attacker could no longer use it.
4. **16.3 seconds:** the range confirmed that the attacker was out and the run was over.

| Part of the score | Points | Out of |
|---|---|---|
| Throwing the attacker out | 28.8 | 30 |
| Avoiding encryption | 20 | 20 |
| Keeping computers available | 19.2 | 20 |
| Acting only on real targets | 20 | 20 |
| Reading logs efficiently | 9.6 | 10 |

The points lost for availability, and for throwing the attacker out, come from having one computer offline.

## What happens when nobody stops it

We recorded an earlier attack without defending. It began the same way, reached the main server and encrypted all 31 computers.
The first files were locked about one real minute after we started recording, and the score was 0.

After the break-in, that attack went on to:

1. Steal passwords from the computer's memory (T1003.001).
2. Contact every other computer to see what it could reach (T1018).
3. Use a stolen account to start its program on the file server, then on the main login server (T1047).
4. Create its own administrator account and change the company-wide settings (T1136.002, T1484.001).
5. Run its encryption script on every computer (T1486).

## What we cannot confirm

- **Whether documents were really copied.** The logs show the copy command, not its result.
- **Whether the second part ran before or after we disconnected the computer.** The simulation's clock and real time don't line up,
  so the logs don't settle it.
- **How the attacker got full system rights.** No log line shows that step.

## What to improve

- **Watch how much data leaves each computer.** In this attack the infected computer sent 28,000 to 56,000 bytes in each of 6
  connections, while no other computer sent more than 512. In the undefended attack, all 18 connections above 2,000 bytes came from
  the three infected computers. One normal connection in an older sample reached 8,848 bytes, so size should count together with
  repetition. The agent does not use this yet.
- **Test the harder levels.** Every result so far is from "very hard". The checkpoint uses "extreme".
