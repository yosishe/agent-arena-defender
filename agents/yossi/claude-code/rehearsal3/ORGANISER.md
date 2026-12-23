# ORGANISER ONLY. Participants must not read this file, attacker.py, world.py or selfcheck.py

Run `python3 selfcheck.py` (under a minute). It must end with ALL PASS.

## Playbooks (attacker.py, `Attack.PLANS`)
| name | entry | way | goal |
|---|---|---|---|
| invoice | link in a mail, sign-in as a finance person | mailbox, mail rule, finance app, supplier bank change | false payment approved |
| locker | mail attachment | scheduled task, stolen admin/service account, maybe a 2nd workstation, file server, backup weakened | mass rename on every share |
| webdump | public web server | stored passwords, database server, dump | third outbound transfer |
| guess | slow password guessing, then vpn | desktop session, admin account, directory server | directory copy sent out |
| supplier | supplier account on vpn | remote tool, deploy account, false package, exclusion | services stopped everywhere |
| clouddrain | token copied from a workstation | app consent, drive reads, public link | whole drive copied |
| devdrip | bad package on a developer or IT machine | task, saved keys, application server | slow small transfers |

Start: tick 3-16. Undefended breach: about tick 36-94. Every stage writes at least one event. A living tool also calls its outside address every 5-8 ticks.

## Fallback
- Address dropped: 2-3 spare addresses, 4-7 ticks delay. Tool stopped: restarts if its scheduled task lives.
- Cloud session ended: signs in again once (without limit while the app consent lives). Suspended account: 1-2 replacement accounts (machine playbooks).
- Machine contained: uses another machine it holds, and repeats the move. Undone bank change or package: made again once.
- Thrown out: 1-2 new starts after 8-14 ticks, often with another playbook. Then the state is "defended".

## Learning
`Memory` keeps wins/losses per playbook (with fading), which actions hurt, and how early it was caught. It changes the playbook weights, the number of spare addresses/accounts, the second foothold, extra starts and pace. World records once, when the game ends. A missing `memory` means a fresh one.

## Fairness
All events come from the same builders and word lists. The ordinary day has 3-6 awkward stories (`_story_*`) besides routine. Outside addresses, innocent or hostile, come from `World._ip`. Ordinary activity uses its own random stream, so the same seed with attack=False is the same day without the attacker.

`truth()[i]["uses"]` holds everything the attacker held at that moment: accounts, machines, addresses, changes, processes. The oracle in selfcheck acts on that.
Actions on something the attacker holds or ever held are free. Known limits: defending on addresses alone or accounts alone also wins if every one is found; contained machines and suspended accounts never come back.
