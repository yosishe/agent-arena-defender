# Agent Arena · Elad (`agents/elad/`)

[Repository Root](../../) · [Module Map](../../MODULES.md) · [Roi's Agents](../roi/) · [Yossi's Agents](../yossi/)

Elad's workspace for independent defender audits, generic behavioral anomaly defense architecture, and offline verification specs for the live `claude-haiku-5-5` defender.

## Files

| File / Folder | Purpose |
| --- | --- |
| [`range-agent/`](range-agent/) | Standalone, single-file Python 3.9 stdlib-only Generic Behavioral Anomaly Defender (`agent.py`, `claude-haiku-5-5`) + offline unseen-attack benchmark (`test_agent.py`) |
| [`ANTI-OVERFITTING-AND-ANOMALY-RESEARCH.md`](ANTI-OVERFITTING-AND-ANOMALY-RESEARCH.md) | Cross-reference of `very_hard`/`extreme` runs with ATT&CK/LOLBAS/Sigma/AI-intrusion patterns, method/access/behavior anti-overfitting invariants, and prioritized anomaly-detection proposals |
| [`UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md`](UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md) | Earlier audit of defenders across 8 unseen attack families + Generic Behavioral Anomaly Layer design + offline benchmark spec |
| [`SUMMARY.md`](SUMMARY.md) | Short summary of Elad's standalone defender (`a26d894`) |
| [`AGENTS.md`](AGENTS.md) | Workspace rules for `elad-agent` |

## How to Use & Verify

- **Read first:** `agents/elad/ANTI-OVERFITTING-AND-ANOMALY-RESEARCH.md`, `agents/elad/UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md`, and `agents/elad/range-agent/README.md`.
- **Offline unseen-attack benchmark (`offline`):**
  `python3 agents/elad/range-agent/test_agent.py -v`
- **Offline checks for the live defender base** (from `origin/roi/range-agent`):
  `python3 agents/roi/range-agent/test_agent.py`
- **Secret hygiene:** Run `sh setup.sh` once after cloning so the Gitleaks pre-commit hook runs on every commit. Keep event materials, range URLs, host/account names, and raw logs strictly outside Git.
