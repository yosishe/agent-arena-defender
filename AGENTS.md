# Agent Arena integration

- Read HACKATHON.md first: it holds what we know about the event. Treat its open questions as unknown, not as facts.
- Keep Yossi's variants in agents/yossi and Roi's in agents/roi. Each is an independent Git repository. Only edit the requested workspace.
- The root tracks tested revisions and shared documentation. Publish a child commit before proposing its gitlink update. Never discard another developer's changes.
- Run sh setup.sh on a fresh recursive clone. Test variants offline with synthetic data. Never commit event materials, credentials, logs or private links.
- Use the organizer's interface when available. One autonomous defender runs in real time on `claude-haiku-5-5` during evaluation.
