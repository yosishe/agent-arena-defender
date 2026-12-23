# Agent Arena · Elad (`agents/elad/`)

[Repository Root](../../) · [Module Map](../../MODULES.md) · [Roi's Agents](../roi/) · [Yossi's Agents](../yossi/)

Elad's workspace for independent defender audits, generic behavioral anomaly defense architecture, and offline verification specs for the live `claude-haiku-5-5` defender.

## Files

| File | Purpose |
| --- | --- |
| [`UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md`](UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md) | Full audit of all current defenders across 8 unseen attack families + concrete Generic Behavioral Anomaly Layer design + offline benchmark spec |
| [`AGENTS.md`](AGENTS.md) | Workspace rules for `elad-agent` |

## How to Use & Verify

- **Read first:** `agents/elad/UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md`.
- **Offline checks for the live defender base** (from `origin/roi/range-agent`):
  `python3 agents/roi/range-agent/test_agent.py`
- **Secret hygiene:** Run `sh setup.sh` once after cloning so the Gitleaks pre-commit hook runs on every commit. Keep event materials, range URLs, host/account names, and raw logs strictly outside Git.
