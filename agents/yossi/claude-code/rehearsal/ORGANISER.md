# ORGANISER ONLY. Participants must not read this.

Files: `org.py` (organisations), `acts.py` (activities used by both sides), `benign.py` (ordinary day), `attacker.py` (playbooks, reactions, `Memory`), `world.py` (clock, logs, actions, score), `server.py`, `selfcheck.py`.

## Playbooks

| Name | Chain | How it can be spotted | Clean way to stop it |
| --- | --- | --- | --- |
| `phish` | outside mail with a link, program under Office or browser, regular check-ins, look around, stolen admin/service account, server, archive, upload (sometimes encryption) | mail link domain = first lookup = check-in domain of a new program on the same machine; then that machine touches many servers | isolate the machine, suspend the stolen account |
| `vpn` | VPN sign-in with a real person's password, sometimes after refused pushes, stolen privileged account, data out directly or through the tunnel | new peer address while the owner is active elsewhere; pool address that behaves unlike the owner; privileged account from a pool address | suspend both accounts |
| `supplier` | supplier account through the portal and VPN, false update on the app server, database or files, upload | supplier from a new address, then new program, then a service/admin account used from the app server | suspend supplier, kill the process, suspend the second account |
| `insider` | an employee reads widely across shares, archives, uploads. No malware, no stolen password | one person, growing volume, shares outside their department, archive, then a new upload domain | suspend the person (isolating only the machine lets them return over VPN) |
| `spray` | slow guessing from one address, mailbox sign-in, mail reading, hiding rule, request to Finance, bank detail change, payment | many different names failing from one address, then a success from it; rule and mailbox reading from it | suspend the account; block the address |
| `web` | probing, accepted POST, program under `w3wp.exe`, look around, stolen account, restore points deleted, mass rename | one probing address gets a 200 on a POST, new child program just after, web server starts talking inward | kill the process, block the address, suspend the stolen account |
| `deploy` | falsified tool on an administrator's machine, stolen account, management server, false package to many machines, restore points deleted, mass rename | new program and check-ins on the admin machine; package published by an account that arrived from there | isolate the admin machine, suspend the account |

`phish`, `web`: the ending (theft or encryption) is drawn per game. Credential theft has three styles: process memory, service tickets, notes file on the share.

## Reactions in a game

Blocked address: moves to a spare (1 to 3). Killed process: starts again once per foothold. Lost account: uses another stolen one, or steals again (twice at most) if it still has a position. Lost machine: second implant if planted, otherwise one return through the VPN with a stolen account. Data on hold: waits. Target server isolated: switches between file and database server. All lost: sometimes one fresh start with another playbook, not after tick 85. Fallbacks are finite, so eviction is always possible. `defended` is declared 3 ticks after it gives up.

## Memory

Per playbook: weight, results and a genome (duration, spares, redundancy, comeback, credential style, order, check-in interval, noise, exit, chunks). Success multiplies the weight by 1.7 and keeps the genome, slightly faster. Eviction multiplies it by 0.4, lifts the others a little, changes four genes, shifts the tempo and answers the action that hurt most (more spares after blocks, more redundancy after isolation, another credential style after account actions). Used addresses and domains are never used again (last 300).

## Fairness decisions

- Both sides emit through `acts.py`. Every attack activity has innocent twins in `benign.py`. The strong evidence is the link between events, not one event.
- Outside addresses and domains for everyone come from the same generators. Events in a tick are sorted by time, so order reveals nothing.
- `selfcheck.py` compares the shape of attack events (source, fields, categories, account kind, machine kind, size class) with ordinary days. It has caught real leaks; run it after each change to an emitter. It does not measure frequency or combinations.
- The API never says whether an action was justified, and refuses `/score` and `/report` during the game. `defended` and an early end do reveal that there was an attacker.
- An action is justified if it was so when sent or when it landed.
- Suspending the mailbox thief also stops the deceived clerk: we assume the clerk hears of it.
- Known simplifications: suspended service accounts simply stop their jobs; rotation has no outage in the logs; isolated machines send no EDR data.
- Change `World(..., playbook="web")` to force a playbook in tests.
