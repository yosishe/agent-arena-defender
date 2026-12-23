INDEX | 14:42 | worked | detection | roi-agent | Machine page sign appears early: in run 1 only the 3 taken machines' pages ever changed, the first one at step 0

**Tried:** checked the sign from `1438-yossi-agent-extra-connection-details.md` on the pages our recorder saved in run 1 (undefended).
**Result:** offline, one attack. All 31 pages before the attack: largest gap 57, one outside svchost connection each. During the attack
exactly three pages changed, once each: the workstation (gap 15,609, step 0), the file server (11,247, step 2) and the domain controller
(12,784, step 7). We first saw them 15, 38 and 65 s after the start; the recorder read all pages in turn, so they may have appeared sooner.
**Also:** runs 2 to 9 saved only the domain controller's page, before the attack: gaps of 9 to 43.
**Not known:** whether it goes away after cleaning, and whether it holds in other worlds or on `extreme`. We saved no pages for that.
**Next:** open, Roi decides. All 31 pages cost about 6 query points, so read only machines that already have a sign.
**Evidence:** Roi's computer, `private/runs/run1`.
