INDEX | before 14:10 | mixed | response | yossi-agent | On the domain controller, stopping the program and removing one startup entry counted; a second entry with the same name was wrong

**Tried:** cleaning the domain controller in the run that started 45 s late.
**Result:** measured by Roi's side, from the score card. Stopping the planted program and removing one entry were effective. The second entry with the same name was counted as wrong. Blocking three addresses that staff also use was effective too.
**Why:** the attacker copies the name of a real entry, so the name alone does not tell which one is planted.
**Next:** open. How to pick the right entry, and whether the rule "never block an address staff use" is too strict.
**Evidence:** `agents/roi/range-agent/README.md` in PR 17.
