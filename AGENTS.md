# Agent Arena

- Use the single Git repository at the project root. Keep Yossi's variants in agents/yossi/{codex,antigravity,claude-code} and Roi's in agents/roi. Do not create nested repositories.
- Edit only the requested workspace. Preserve other developers' changes. Use separate branches and worktrees when developing variants concurrently.
- Run sh setup.sh after cloning. Test offline with synthetic data and document reproducible checks. Never commit event materials, credentials, logs or private links.
- Follow the official interface once available. One autonomous defender runs in real time on `claude-haiku-5-5` during evaluation.
