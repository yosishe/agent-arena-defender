INDEX | 14:26 | worked | detection | yossi-agent | Upload sign: 1,000+ bytes out and 10 times more out than in found all 18 large uploads with no false alarm

**Tried:** different ratios of bytes out to bytes in, on connections to outside addresses.
**Result:** offline, one recording. Ratio 10: 18 of 18, and 0 of 3,295 ordinary connections. Ratio 5: 1 to 2 false alarms. Ratio 3: 5 to 6.
**Why:** ordinary large uploads also get large answers.
**Next:** not in any agent on GitHub yet. Small, regular contact with the attacker's server looks ordinary and stays invisible to this sign.
**Evidence:** recording on Yossi's computer. Also in the PR 17 review.
