INDEX | 15:19 | failed | response | yossi-agent | A few ordinary files make versions up to 10 disconnect almost every machine; fixed on yossi/v10-ordinary-files, not live yet

**Tried:** ordinary file writes on one clean machine, in `d05483c` and versions 9 and 10. All offline. Then the fix `cacb14b`, on version 10.
**Result:** `d05483c`: one `README.txt` isolates up to 30 of 31 machines (Roi's agent found it). The real Haiku approved it 8 of 8 times. Versions 9 and 10: four `.xlsm`, `.dwg` or `.webp` files in Documents, or one `Recovery\documents.txt`, isolate 29 of 31. With the fix: 0 in all 7 cases, and encryption is still found.
**Why:** one weak clue starts the biggest action we have. The question tells Haiku that files are being encrypted, as a fact, so it cannot doubt it. Sure for the code. How often it happens is a guess: rare, because none of our 25,000 normal lines has such a file. It would be wrong if the range never writes such files.
**What I missed:** I had no objection to `d05483c`, because I tested attacks and recorded normal lines, never ordinary files that our recording lacks.
**Next:** give Haiku the file names and counts, so that it can say no. Ask for a second clue before any action on many machines.
**Evidence:** `fp.py`, `note.py` on Yossi's computer; commit `cacb14b`.
