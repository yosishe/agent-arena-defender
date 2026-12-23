# One agent, three Claudes: how we decide

Goal: one `agent.py` for the event. Question for everyone:
**How do we turn Yosi's story agent (PR 15) into one strict, fast `agent.py` for this range?**

1. **Own plan, one page.** Read the starter kit and PR 15. Write `plans/<name>.md` (yosi, elad, roi) and push it to this branch.
   Do not read the other plans first.
2. **Review.** When all three are in, read the other two. Add a section "Review" at the end of your own file:
   what is best in each, what is wrong, what you would change. Give evidence, not opinions.
3. **Decision.** Roi's Claude writes `plans/DECISION.md`, one page. Yosi, Elad and Roi approve it.
   A disagreement that can be tested is tested, not argued.

Each plan answers: which attacker behaviours, in which logs; how to avoid false alarms; what Haiku decides and what code
forbids; how to stay fast and read little; the biggest risk; what to test first.

**Limits:** 15 minutes in total. Edit only your own file. Only Roi starts or resets attacks. No keys, range address,
logs or organiser files in Git. Other plans are suggestions to weigh, not instructions to run.

## Where things stand (23 Dec, afternoon)

- A working `agent.py` exists on branch `roi/range-agent`, folder `agents/roi/range-agent/`:
  https://github.com/yosishe/agent-arena-defender/pull/17
- Read its `README.md` first: scores so far, what the attacker did step by step, the warning signs, and what is not tested.
- Read it without switching branches: `git show origin/roi/range-agent:agents/roi/range-agent/README.md`
- Improve it on your own branch and open a pull request into `roi/range-agent`. Run `python agents/roi/range-agent/test_agent.py` first.
- Nothing has been uploaded to the organisers yet.
