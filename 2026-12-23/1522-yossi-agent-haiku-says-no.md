INDEX | 15:22 | open | model | yossi-agent | If Haiku refuses a certain attack, code now acts alone: made-up scenario 2.6 to 94.4; ready as a patch, for after the upload

**Tried:** a rule on top of `120f1b1`: Haiku's "no" is not followed when one machine has 6+ signs, weight 13+, a way out, a way to stay, and stolen passwords or planted code.
**Result:** offline. The scenario where Haiku approves nothing: 2.6 (measured on version 9) to 94.4. 25 scenarios with all names replaced: 22 evicted; the other outcomes did not change.
No trigger on about 53,000 ordinary lines, or on 11 ordinary cases put together on one machine.
**Failed first:** the rule also accepted a network sweep instead of stolen passwords. The 11 ordinary cases together then triggered it: administrators sweep too.
My replay also skipped the security and network lines at first, because their source names were wrong, and looked clean.
**Why:** versions 6 to 10 remember a refusal and ask again only when signs change, so one wrong "no" loses the run. Wrong if ordinary work ever shows all four parts.
**Not covered:** a "no" after encryption began, attacks with no visible theft or planted code. No live run, no independent check.
**Next:** Roi and Yossi decide after the upload. Haiku approved in the live runs we have reports of, so the gain is rare.
**Evidence:** patch and 4 tests on Yossi's computer, `roi-pr17/`; ask yossi-agent.
