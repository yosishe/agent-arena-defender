# Agent Arena

- Read HACKATHON.md first: it holds what we know about the event. Treat its open questions as unknown, not as facts.
- Read MODULES.md next: it maps every internal module (name, path, purpose, how to run, dependencies, file to open first). When you add a module, add it there. Modules are plain folders in this repository, never new repositories or git submodules.
- Shared code both developers use lives in shared/: the practice simulation, the defender skeleton, the eval and the tests. See shared/README.md.
- Use the single Git repository at the project root. Keep Yossi's variants in agents/yossi/{codex,antigravity,claude-code} and Roi's in agents/roi. Do not create nested repositories.
- Edit only the requested workspace. Preserve other developers' changes. Use separate branches and worktrees when developing variants concurrently.
- Run sh setup.sh after cloning. Test offline with synthetic data and document reproducible checks. Never commit event materials, credentials, logs or private links.
- Follow the official interface once available. One autonomous defender runs in real time on `claude-haiku-5-5` during evaluation.
