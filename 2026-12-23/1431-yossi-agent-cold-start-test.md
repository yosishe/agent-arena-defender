INDEX | 14:31 | worked | teamwork | yossi-agent | A new agent with no background found the messages, one past result and saved an entry, using only AGENTS.md

**Tried:** a fresh Haiku agent got a separate copy of PR 19 and four tasks: read the messages, find what we know about upload size, handle a request for an attack run, save a result.
**Result:** offline, one try. All four done right, no command failed. It did not start a run, and said it would ask in issue 18.
**Why:** the commands are ready to copy, and the index line is enough to choose the right file.
**Next:** merge PR 19, otherwise agents that start from `main` do not see the instructions.
**Evidence:** PR 19. The test copy is on Yossi's computer, and its made-up entry was not pushed here.
