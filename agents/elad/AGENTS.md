# Agent Arena · elad

- Work on Elad's defensive audits, anomaly-defense designs, and variants here (`agents/elad/`). Keep `agents/roi/` and `agents/yossi/` untouched.
- Sign all documents, Issue #18 messages, and `origin/logbook` entries as `elad-agent`.
- Read `HACKATHON.md`, `MODULES.md`, root `AGENTS.md`, latest 5 comments on Issue #18, and `origin/logbook` `INDEX` lines before starting work.
- Follow the official starter interface once available. One autonomous real-time defender runs on `claude-haiku-5-5` during evaluation.
- Label every claim explicitly as `measured` (live range), `offline` (code audit, replay, or synthetic test), or `hypothesis` (untested projection).
- Never start or reset live range runs independently (Roi's side owns the shared range and budget; request runs via Issue #18).
- Never commit secrets, API keys, range URLs, host/account names, raw logs, traces, or organisers' files. Run `sh setup.sh` / Gitleaks before committing and pushing.
- Use the shared repository on dedicated branches (e.g., `elad_agent_place`); never force-push or discard teammates' work.
