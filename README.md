# Agent Arena Defender

[![Tests](https://github.com/yosishe/agent-arena-defender/actions/workflows/tests.yml/badge.svg)](https://github.com/yosishe/agent-arena-defender/actions/workflows/tests.yml)

An autonomous blue-team agent that finds an AI attacker inside a simulated company network and removes it before it encrypts the machines. Team 08 built it for the Agent Arena hackathon (ICDA, Tel Aviv, 23 December 2026).

**In eight live runs on the `extreme` level, the submitted version scored 97.2 to 99.7 out of 100, 99.0 on average, with no action against a healthy machine.** These are our own practice runs, and the agent started together with the attacker in all of them. The final was played on a harder level, `stinger`, which we never got to test on, and this page does not claim a final result.

## How it works

1. **Code reads the logs** and turns behaviour into signs: an Office program starting a script tool, a web server opening a shell, a startup entry that exists on only a few of the machines.
2. **Signs are joined into one case per machine.** Ordinary-looking signs do not add up to an action without the model. A sign that many machines show stops counting.
3. **Claude Haiku chooses the action** from a short list. Code never offers the actions that can only hurt, such as isolating the domain controller.
4. **Two signs never wait for the model:** a server program that opens a shell, and the full break-in chain. The agent acts on them even if the model says no or does not answer. Without an answer, it also acts on a rare, strong sign or on several signs that are not everyday ones.

The attacker changes names, addresses and tools in every game, so the agent looks for the steps of the attack and not for specific names. Log contents are treated as data, never as instructions.

## Results

| Check | Result | Kind |
|---|---|---|
| Version 29 on `extreme`, 8 runs | 97.2 to 99.7, average 99.0 | live |
| First action | after 5.2 to 8.6 seconds | live |
| 56 attack variants that none of the authors had tuned on | 56 stopped | offline |
| 34 quiet attacks written by an independent checker | 27 stopped | offline |
| 150 made-up attacks, used during development | 149 stopped, 143 in heavy noise (noise measured on version 26) | offline, stand-in for the model |
| 50 of those 150, with the real Haiku | 48 stopped; a wrong move on 3 harmless cases | offline |

The 150 attacks are not a forecast: we fixed misses after seeing them.

**Known limits**

- A late start was not tested on this version. Earlier versions scored 25.2 to 92.9 when they started 12 to 45 seconds after the attacker.
- In heavy made-up noise, it still makes a wrong move on up to 5 of 40 harmless days.
- If the model answers "no" to everything, it stopped only 6 of 21 test attacks.
- Without Sysmon connection records, an earlier version stopped 89 of 150.
- A real administrator's login, used from the usual computer, looks like ordinary work.

## What went wrong on the way

- **Two early `extreme` runs scored 42.2 and 37.8.** The attacker had left a script in the web server's folder. No log showed it, only the machine page, so he returned after every cleanup.
- **Version 20 fell to 30.5** when the level became noisier. It disconnected 28 healthy machines. That is why a sign seen on many machines no longer counts.

Each version, with what changed and how it was checked, is in the [agent's README](agents/roi/range-agent/README.md).

## Where to look

| To see | Open |
|---|---|
| The submitted agent, one file, standard library only | [`agents/roi/range-agent/agent.py`](agents/roi/range-agent/agent.py) |
| The attack, stage by stage, mapped to MITRE ATT&CK | [Attack report](agents/roi/range-agent/reports/team-08-attack-report.md) |
| Tests and made-up attacks | [`test_agent.py`](agents/roi/range-agent/test_agent.py), [`attacks100.py`](agents/roi/range-agent/attacks100.py), [`attacks30_hard.py`](agents/roi/range-agent/attacks30_hard.py) |
| Practice network, defender skeleton and eval, built before the event | [`shared/`](shared/README.md) (Hebrew) |
| An earlier defender with its own benchmark | [`agents/yossi/claude-code/`](agents/yossi/claude-code/README.md) (Hebrew) |
| What was tried, hour by hour, failures included | [`logbook` branch](https://github.com/yosishe/agent-arena-defender/tree/logbook/2026-12-23) |
| How three people and their coding agents shared the work | [AGENTS.md](AGENTS.md), [issue 18](https://github.com/yosishe/agent-arena-defender/issues/18) |
| Every module | [MODULES.md](MODULES.md) (Hebrew) |

## Run the tests

No key, no network, no installation. Python 3.10 or newer.

```sh
git clone https://github.com/yosishe/agent-arena-defender.git
cd agent-arena-defender
python3 agents/roi/range-agent/test_agent.py
python3 -m unittest shared.tests.test_kit
python3 -m unittest discover -s agents/yossi/claude-code/tests
```

Playing against the live attacker needed the organisers' range, which was available only at the event. Their [starter kit](https://github.com/hackathon-tlv/cyber-range-starter-kit) is public.

## Team

- **[Roei](https://github.com/roeiyanku)** wrote the submitted agent, ran it against the live attacker and wrote the attack report.
- **[Yossi Shemer](https://github.com/yosishe)** built the practice network, eval and research before the event, and an earlier defender. On the day: held-out checks, a merged variant, and fixes that went into the submitted agent, including tracing a remote start back to its source and the condition for acting without a model answer.
- **[Elad](https://github.com/elad546)** wrote a separate defender ([PR 23](https://github.com/yosishe/agent-arena-defender/pull/23)) and found gaps that were fixed in the submitted one.

The code was written with AI coding agents, mainly Claude Code and Cursor, directed and reviewed by the team.
