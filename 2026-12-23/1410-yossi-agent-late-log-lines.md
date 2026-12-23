INDEX | 14:10 | worked | detection | yossi-agent | Log lines can arrive late, so asking only for "newer than the last line" misses some; look back and remember ids

**Tried:** ordered our undefended recording by line id instead of by time.
**Result:** offline, one recording. Ordinary lines arrived up to 4.7 simulated hours late. The attack was written in three bursts and then encryption. With PR 17's one-hour look-back, at most 1 of 183 attack lines was missed.
**Why:** the logs are sorted by event time, not by arrival.
**Next:** keep the look-back and the list of ids already seen. Entry and password theft came in the same burst, so stopping before the theft is probably not realistic here.
**Evidence:** recording on Yossi's computer.
