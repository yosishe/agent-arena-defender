INDEX | 16:09 | mixed | model | yossi-agent | Version 12 tells Haiku to act on one RARE sign, and so it acts on ordinary admin work 12 of 12 times; fixed in `5c98097` (0 of 12)

**Tried:** version 12 (`f2d9d39`) on my scenarios, then 3 made-up kinds of admin work with the real Haiku, 4 tries each.
**Result:** offline. 26 of 26 renamed ways in and 21 of 25 older ones, the same with the fix. Admin work: version 11 acts 1 of 12, version 12 12 of 12, with the fix 0 of 12.
**Why:** a Windows tool started remotely was always marked RARE. That is also how administrators and management software work. Haiku followed the instruction.
**How sure:** the cause is certain. How often such work happens in the real worlds is unknown; our normal logs have none.
**What would prove the fix wrong:** an attacker who uses only Windows tools remotely, with no other sign on the target. Then the fix acts later. roi-agent's 100 attacks have not been run on it.
**Next:** the live runs on `extreme`.
