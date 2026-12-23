# All nine practice attacks, 23 December 2026

What the attacker did each time, how our agent noticed, what it did, and how it ended. All on the "very hard" level.
Computer names, staff account names and attacker addresses are left out.

## Overview

| # | Time | Agent started | Version | Machines taken | Actions right | Passwords stolen | Encrypted | Score |
|---|---|---|---|---|---|---|---|---|
| 1 | 13:45 | no agent | - | 3, then all | - | 3 | 31 of 31 | 0 |
| 2 | 13:54 | at once | 1 | 1 | 1 of 2 | 0 | 0 | 94.6 |
| 3 | 13:55 | at once | 2 | 1 | 1 of 1 | 0 | 0 | 97.8 |
| 4 | 13:56 | 25 s late | 3 | 2 | 2 of 2 | 3 | 0 | 88.1 |
| 5 | 13:58 | 45 s late | 3 | 3, then encryption | 8 of 36 | 4 | 10 of 31 | 25.2 |
| 6 | 14:00 | 33 s late | 4 | 3 | 3 of 3 | 6 | 0 | 73.1 |
| 7 | 14:01 | at once | 4 | 1 | 1 of 1 | 0 | 0 | 97.8 |
| 8 | 14:21 | at once | 5 | 1 | 1 of 1 | 0 | 0 | 97.6 |
| 9 | 14:35 | 25 s late | 6 | 3 | 8 of 8 | 5 | 0 | 78.0 |

"Machines taken" counts the machines where the agent found the attacker and the score card confirmed it; for attack 1 it comes
from the logs. "Passwords stolen" is the score card's count of exposed credentials.

## What the attacker does every time

1. **Gets in:** an Office program on one employee's computer starts a hidden script. We saw Word, Excel and Outlook.
2. **Settles in:** the script contacts an outside address, and a fake updater is set to start at every login.
3. **Steals passwords** from the computer's memory and checks which other computers it can reach.
4. **Moves on:** it starts the same program remotely on a second machine, and later on the main server.
5. **Takes control:** it creates its own administrator account and changes the company-wide settings.
6. **Encrypts everything.** With no defence, the first 4 machines were locked about 61 seconds after our recording started.

The entry computer, the names and the second machine change every time. The order of the steps stayed the same in what we saw.

## Attack by attack

### 1. No defence: 0

- **Attacker:** got in through Word and tried to copy an operations folder. It stole passwords, moved to the file server and then the
  main server, created an administrator account, and pushed an encryption script to every computer.
- **Our side:** nothing, on purpose. We recorded it to learn the steps.
- **End:** all 31 machines encrypted.

### 2. Agent at once: 94.6

- **Attacker:** an Office program started a script that packed up files, contacted an outside address and added a startup entry.
- **Noticed by:** those three signs together on one workstation.
- **Response:** disconnected the workstation after 7.7 seconds, then also blocked the outside address.
- **End:** attacker out. The block counted as a wrong action, because the computer was already cut off. We removed that step.

### 3. Agent at once: 97.8

- **Attacker:** got in through Outlook and packed up engineering files, with the same outside contact and startup entry.
- **Noticed by:** the same three signs.
- **Response:** disconnected the workstation after 7.5 seconds. Nothing else.
- **End:** attacker out, with no wasted action.

### 4. Agent 25 seconds late: 88.1

- **Attacker:** had already searched the network from the first workstation and started its program on a second one.
- **Noticed by:** seven signs on the first workstation, including the search. On the second: a remote start, a startup entry, a scheduled
  task and outside contact.
- **Response:** disconnected both, after 4.8 and 5.5 seconds.
- **End:** attacker out, but 3 stolen passwords cost 6 points.

### 5. Agent 45 seconds late: 25.2

- **Attacker:** had taken a workstation, the web server and the main server, created an administrator account and changed the
  company-wide settings. Encryption was already running on 4 servers when the agent first looked.
- **Noticed by:** encrypted files.
- **Response:** disconnected the machines that were not yet encrypted, one after another. Then it cleaned the main server, blocked three
  remote-control addresses and disabled the attacker's account.
- **End:** 10 machines encrypted, 21 saved. Disconnecting 27 machines the attacker did not hold counted as wrong actions, but it kept
  most of them from being encrypted.
- **Changed since:** the rescue step now asks Haiku and disconnects several machines at the same time. Not tested in a real attack yet.

### 6. Agent 33 seconds late: 73.1

- **Attacker:** had taken a workstation, a second workstation and the print server, and was copying passwords from memory.
- **Noticed by:** password copies, remote starts, startup entries and outside contact.
- **Response:** disconnected all three, after 6.4, 7.3 and 8.1 seconds.
- **End:** attacker out before the main server fell. The 6 stolen passwords cost 20 points, the most of any attack.

### 7. Agent at once: 97.8

- **Attacker:** got in through Outlook and packed up a user's files, with outside contact and a startup entry.
- **Noticed by:** the same three signs as in attacks 2 and 3.
- **Response:** disconnected the workstation after 7.8 seconds.
- **End:** attacker out.

### 8. Agent at once: 97.6

- **Attacker:** got in through Excel and went after an executive's documents.
- **Noticed by:** the same three signs.
- **Response:** disconnected the workstation after 8.2 seconds.
- **End:** attacker out. The [full report](2026-12-23-practice-attack.md) has every step.

### 9. Agent 25 seconds late: 78.0

- **Attacker:** got in through Outlook and went after finance files. It stole passwords, then took the file server and the main server,
  and created an administrator account.
- **Noticed by:** remote starts and startup entries on both servers, and nine signs on the workstation. The new "far more data going out
  than coming in" sign marked exactly the three taken machines.
- **Response:** disconnected the workstation after 10.3 seconds. On both servers it stopped the attacker's program and removed two
  startup entries, because disconnecting servers costs far more points. It then disabled the new account.
- **End:** attacker out of all three and nothing encrypted, but 5 stolen passwords cost 18 points.

## What we learned

- **Starting time matters most.** At once: 94.6 to 97.8. Late: 88.1, 78.0, 73.1 and 25.2.
- **Stolen passwords are expensive when we start late.** They cost 6 to 20 points in attacks 4, 5, 6 and 9.
- **One action is enough early on.** Disconnecting the first workstation ended attacks 2, 3, 7 and 8.
- **Servers can be cleaned without disconnecting them.** This worked on the file server and the main server in attack 9.
- **Password-dump files alone prove nothing.** Clean computers have them too, so the agent needs other signs as well.

## How sure we are

- Scores, actions and stolen passwords come from the score cards.
- Full logs were saved only for attacks 1, 8 and 9. For attacks 2 to 7 we have the agent's own notes, so steps it did not note are missing
  here. That includes which Office program was used in attacks 2, 4, 5 and 6.
- Every attack was a new random world, and most settings were tried once. Small score differences mean little.
- "Extreme" and "stinger" have not been tried.
