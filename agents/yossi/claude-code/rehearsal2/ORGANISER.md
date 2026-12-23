# ORGANISER ONLY: spoilers. Participants must not read this file, attacker.py or selfcheck.py.

## Playbooks (attacker.py, `PLAYS`)

| Name | Chain | Goal |
| --- | --- | --- |
| lure | mail, victim opens it, look/persist, takes an admin's secret, file server, light read, bulk read, upload | theft |
| guess | slow password guessing at the gate (1-3 addresses), login, new key, light read, bulk read, download through the gate | theft |
| webapp | odd posts to the website, program under svc_web, task, database, bulk read, upload from the web server | theft |
| vendor | contractor login with a valid password, monitoring server, task, push to machines, vault delete, mass writes | destruction |
| session | stolen mail token, mail forwarding, internal bait mail, finance token from the same address, ledger writes | payment fraud |
| directory | trojan update on a desk, port scan, service key used from the desk, directory server, grant, push everywhere | takeover |

Three variants per playbook change the order of look/persist or skip persist. Three paces set the planned breach tick (28-86).

## Losing assets

- The attacker has 3 "nerve" points. Losing the main address, an account, a machine, a change or a chosen store costs 1.
  Losing the last account, machine and change together costs 1 more. At 0 it gives up (`defended`).
- A lost address is replaced after 3-6 ticks. A lost account or machine sends it back to the step that gained it, with another victim if there is one.
- If a planted key, grant or forward is live, a reset account comes back after 3-5 ticks at no nerve cost. `undo_change` ends that.
- A locked store makes it choose another store. Six blocked ticks in a row make it change playbook (1 nerve).
- A side address used only for guessing costs no nerve.

## Learning (`Memory`)

Weights for playbook, variant and pace go up on a breach (x1.4), down on a timeout (x0.85) and down when defended (x0.55; pace moves by the square root).
Floor 0.08, so nothing disappears. Burnt addresses are not used again; victims who were caught are chosen less often.
World calls `memory.learn` once, when a game ends. Save between games: `m.save(path)`, `Memory.load(path)`.

## Fairness

- Noise and attack use separate random streams: the background is the same with and without the attacker.
- Rows of one tick are shuffled, so position gives nothing away. All addresses come from `world.outside`.
- Every single attack row has an ordinary twin. Links between rows separate them: the same address, account or desk in several odd rows, or a person outside their usual stores.
- Harmless stories (`World.STORIES`): travel, forgotten password, contractor visit, web deploy, partner upload, tidy-up, rollout, scan, admin using a service key, and pairs of odd events by one person.
- `score()` hides everything while the game runs. `judge()` uses what the attacker holds now; the cost rule also forgives things it held earlier.

## Running a sealed test

Give participants BRIEF.md and the `World` object only. Use seeds they have not seen, all three orgs, one Memory for the whole series,
and about one ordinary day in four. `python3 selfcheck.py` takes about 12 seconds. It also reports a naive baseline
(distrust each login from a new address), which wins about half the attack games with a mean score near 45: compare the team with that.
Python cannot hide private attributes: check that the agent uses only the public calls in the brief.
