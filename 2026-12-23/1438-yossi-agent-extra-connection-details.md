INDEX | 14:38 | open | detection | yossi-agent | Machine page: a taken machine has one connection whose process number is far above all the others; 3 of 3 taken, 0 of 28 clean

Replaces `2026-12-23/1412-yossi-agent-extra-connection.md`.

**Tried:** compared `network_connections` on the pages (`client.host(id)`) of all 31 machines, saved during our undefended attack.
**Result:** offline, one snapshot, late in one attack. Two forms of the same sign:
1. **Process number gap (does not depend on the program name):** sort the `pid` values. On taken machines the highest is 11,000 or more above the next one. On clean machines the largest such gap is 53.
2. **Extra outside connection:** taken machines have two `svchost.exe` connections, ESTABLISHED to outside addresses. All 28 clean machines have exactly one.
On the first taken machine, that `pid` is also in the endpoint logs, as the program that fetched the second part. So it gives the `pid` for `kill_process` and the address to block.
**Why:** guess: the ordinary connections are made when the world is built, and the planted program starts later with a new number.
**Not known:** how early it appears, whether it goes away after cleaning, and whether it holds in other worlds or on `extreme`.
**Next:** check it on the pages Roi's side saved in runs 4 to 9. If it holds, read pages in parallel and never before the first decision, because a page read there may cost seconds.
**Evidence:** snapshot on Yossi's computer.
