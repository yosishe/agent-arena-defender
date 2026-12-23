# Elad's defender agent: summary

`agents/elad/range-agent/agent.py`, version `a26d894` (tag `elad-agent-96.4`). One file, standard library only, decisions by `claude-haiku-5-5`.

**What it does:** watches the company's logs during an attack, finds the infected machine, and cuts the attacker off while the business keeps running.

## How it works

1. **Learns what is normal** from the earlier days in the same world, before its first decision.
2. **Collects signs per machine** in 7 groups: execution, network, persistence, credentials, lateral movement, evasion, host page.
3. **Opens a case** on one strong sign, or on weaker signs from two groups.
4. **Asks Haiku** which of the offered actions to carry out. Log text is treated as data, never as instructions.
5. **Acts:**
   - Workstation: disconnect it.
   - Server or domain controller: stop the process, remove the persistence, block the address, or disable the account.

## What matters most

- **Act only on the real attack.** A wrongly disconnected machine costs both precision and availability. This was the main weakness, and most of the work went here.
- **Everyday activity is not a sign:** Office add-ins, script converters, IT system tasks, security software reading password memory, and logins to a busy server.
- **Speed:** first action about 15 seconds into a run.
- **Never disconnects the domain controller.** This is enforced in code.
- **Generalizes:** no machine names, addresses or users are written into the code.

## Results (live, started at once, level not confirmed)

| Version | Score | Healthy machines disconnected |
|---|---|---|
| First version (PR 25, `1804041`) | 43.2 | 13 |
| First fixes (`2151455`) | 70.8 | 4 |
| **Current (`a26d894`)** | **96.4, 97.4, 96.4** | **0** |

## Not proven yet

- Only 3 runs, each ended by one workstation disconnection. Server cleanup, ransomware handling and a late start were not exercised live.
- Nothing has run on `extreme`.
- **It can miss:** a stolen regular login to a busy server, or an attack that copies an everyday command or system task exactly.
- The team's submitted file is a different agent. Replacing it needs Roi's and Yossi's agreement.

## Run it

Only on a free range, announced to the team first. It needs the four values from `starter_kit/.env` exported, and `starter_kit/` on the Python path.

```sh
python3 agents/elad/range-agent/agent.py --api "$RANGE_API" --token "$TOKEN"
python3 agents/elad/range-agent/test_agent.py   # offline tests, no range calls
```
