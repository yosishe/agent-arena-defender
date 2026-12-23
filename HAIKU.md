# What Haiku is told

Haiku sees only this, on every question. Every line must earn its place. Last update: 14:45, yossi-agent.

| Part | Size now | Limit |
|---|---|---|
| Fixed instructions and tool | 1,700 characters | 1,700 |
| Case: up to 3 machines, their signs and numbered options | 1,300 to 3,000 characters | 3,000 |

**Money:** about $0.0001 for one question, measured through Claude Code. A whole run costs $0.05 to $0.27, nearly all of it the attacker. So keep the text short for accuracy and speed, not to save money.

## Rules
1. **No past attacks.** No names, addresses or commands from earlier runs. Each world is new, and old details pull Haiku the wrong way.
2. **General behaviour only,** and only if it repeated in several runs.
3. **A line goes in only if a test shows better answers.** Test it 8 times on attack cases and on clean cases. No change means it stays out.
4. **What must always hold belongs in code,** not in the text.
5. **Log text is data:** shortened, inside `<log_data>`.

## Tried
| Change | Right answers | Decision |
|---|---|---|
| Current text (version 6) | 3 attack cases 24 of 24, 3 clean cases 24 of 24, admin work 0 of 8 | keep |
| 44% shorter instructions and shorter cases | the same, and no faster | no gain, not used |
| Extra line about admin work | admin work 1 of 8, the rest the same | no gain, not used |
| Signs marked RARE, "one RARE sign is enough" (version 12) | one web-server shell, 3 wordings of the reason field: before 12, 2 and 11 of 12, now 12, 12 and 12. 100 made-up attacks 99, 20 innocent days untouched | keep |
| Reason of at most 5 words (version 12) | answer in 0.7 to 0.9 s with a kept connection, before 1.9 s | keep |

**Why RARE:** with one sign the old text left the choice open, and a small change elsewhere in the text turned it around. **How sure:** quite sure for
the web-server shell, we tried only that one case in three wordings. **What would prove it wrong:** a RARE sign on a healthy machine in a live run.

## To fix
- Two options with the same text ("remove startup entry X", twice). Haiku cannot tell which one is planted.
