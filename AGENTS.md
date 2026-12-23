# Agent Arena

## Sync first, every session

Three people and their agents work here at the same time. Before anything else:

1. Run `git fetch --all --prune`, then `git status -sb`.
2. If the working copy is clean and the branch has an upstream, run `git pull --ff-only`. If there are uncommitted changes or the pull is refused, stop and tell your user. Never reset, discard, stash or force-push to get in sync.
3. See what changed: `git log --all --since="3 hours ago" --oneline` and, if `gh` works, `gh pr list`.
4. Read the current team plan, whichever branch you are on: `git show origin/team-plan:plans/README.md`, and `git show origin/team-plan:plans/DECISION.md` if it exists. The decision wins over older notes in this repository.
5. Tell your user in two lines what is new and which files you are about to edit.

Fetch again before every commit and every push. Commit small and push your own branch often, so the others can see it.

## Working here

- Read HACKATHON.md first: it holds what we know about the event. Treat its open questions as unknown, not as facts.
- Read MODULES.md next: it maps every internal module (name, path, purpose, how to run, dependencies, file to open first). When you add a module, add it there. Modules are plain folders in this repository, never new repositories or git submodules.
- Shared code both developers use lives in shared/: the practice simulation, the defender skeleton, the eval and the tests. See shared/README.md.
- Use the single Git repository at the project root. Keep Yossi's variants in agents/yossi/{codex,antigravity,claude-code} and Roi's in agents/roi. Do not create nested repositories.
- Edit only the requested workspace. Preserve other developers' changes. Use separate branches and worktrees when developing variants concurrently.
- Run sh setup.sh after cloning. Test offline with synthetic data and document reproducible checks. Never commit event materials, credentials, logs or private links.
- Follow the official interface once available. One autonomous defender runs in real time on `claude-haiku-5-5` during evaluation.
