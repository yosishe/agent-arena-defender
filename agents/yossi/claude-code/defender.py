"""The defender. Two lanes, so that the defence never waits for the model.

  fast lane   code. Two different signs on one target: act now.
  slow lane   Haiku, in the background. One sign: attack or innocent? Meanwhile code keeps defending.

If Haiku is slow, refuses, is cut off or fails, nothing stops: the case simply waits for a
second sign, which is what code would have done without a model.

The only thing this file knows about the outside world is the adapter (shared/connect/CONNECT.md).
"""
import json

from case_file import CaseFile

ORDER = {"disable_account": 0, "isolate_host": 1, "block_ip": 2, "kill_process": 3}
MAX_TRIES = 3            # a failed action is tried again on later ticks, up to this many times


class Defender:
    def __init__(self, adapter, settings, judge=None, log_path=None, recording=()):
        self.adapter, self.s, self.judge, self.log_path = adapter, settings, judge, log_path
        self.file = CaseFile(settings, recording)
        self.allowed = None        # action names the arena accepts, read once
        self.seen_until = 0
        self.done = {}             # (action, target) -> tick
        self.tries = {}
        self.asked = {}            # (action, target) -> (points when last asked, tick when first asked)
        self.no_answer = {}
        self.approved = set()      # cases Haiku said to act on as soon as another sign appears
        self.decisions = []        # for the debrief
        self.isolated = 0

    # ---------- one turn ----------
    def __call__(self, _sim=None):
        now = self.adapter.now()
        if self.allowed is None:
            self.allowed = set(self.adapter.list_actions())
        new = self.adapter.fetch_logs(since=self.seen_until + 1)
        self.seen_until = now
        self.file.add(new, now)
        cases = self.file.cases()
        ranked = sorted((c for c in cases.values() if self._open(c)),
                        key=lambda c: (ORDER[c.action], -c.points))
        clear = [c for c in ranked if c.points >= self.s["act_at"][c.action]]
        unclear = [c for c in ranked if c not in clear and c.points >= self.s["ask_model_at"][c.action]]

        who = self.s["who_may_act"]
        if who == "haiku_only":
            unclear, clear = clear + unclear, []
        elif who == "haiku_first" and self.judge:
            unclear, clear = clear + unclear, [c for c in clear if self._waited_too_long(c, now)]
        self.left = self.s["max_actions_per_tick"]
        for c in clear:
            self._act(c, now, "code", cases)
        ahead = who == "haiku_only" and self.s["approve_ahead"]
        if ahead:
            self.approved &= set(cases)        # the evidence aged out, and the approval with it
            for c in ranked:
                if c.key in self.approved and c.points >= self.s["act_at"][c.action]:
                    self._act(c, now, "haiku, ahead", cases)
            unclear += [c for c in ranked if c not in unclear]
        if not self.judge:
            return
        for key, verdict in self.judge.collect(now):
            case = cases.get(key)              # the evidence may have aged out while Haiku was thinking
            self._log({"tick": now, "verdict": verdict, "case": list(key)})
            if verdict["decision"] == "none" and (who == "haiku_only" or self.no_answer.setdefault(key, 0) < 1):
                self.no_answer[key] = self.no_answer.get(key, 0) + 1   # one more chance later, then it is up to a second sign
                self.asked.pop(key, None)
            clear_now = case and case.points >= self.s["act_at"][case.action]
            if ahead and not clear_now and (verdict["decision"] == "next_sign" or (     # an action we don't trust it with on one sign
                    verdict["decision"] == "act" and self.s["ask_model_at"][key[0]] > 1)):
                self.approved.add(key)
            elif case and self._open(case) and not self.s["model_only_advises"] and (
                    verdict["decision"] == "act" or (verdict["decision"] == "next_sign" and clear_now)):
                self._act(case, now, "haiku", cases)
        for c in unclear:
            if self._open(c) and self.asked.get(c.key, (0, 0))[0] < c.points:   # ask again only on new evidence
                question = {"case": c, "now": now, "events": self.file.about(c), "usual": self.file.usual,
                            "ahead": ahead and c.points < self.s["act_at"][c.action],
                            "clear": c.points >= self.s["act_at"][c.action],     # only when Haiku decides those too
                            "known_addresses": sorted(map(str, self.file.known.get(c.target, ())))[:8],
                            "elsewhere": [o for o in ranked if o.key != c.key][:6],
                            "done": [f"{a} {t}" for a, t in self.done][-6:]}
                if self.judge.ask(question):
                    first = self.asked.get(c.key, (0, now))[1]       # the deadline counts from the first question
                    self.asked[c.key] = (c.points, first)

    def _waited_too_long(self, case, now):
        asked = self.asked.get(case.key)
        return asked is not None and now - asked[1] >= self.s["clear_deadline_ticks"]

    # ---------- guardrails: what is forbidden here is a wall, not a request in a prompt ----------
    def _open(self, case):
        return (case.key not in self.done and case.action in self.allowed
                and case.target not in self.s["never_touch"]
                and not (case.action == "block_ip" and not self.file.is_outside(case.target))
                and not (case.action == "isolate_host" and self.isolated >= self.s["max_isolations"]))

    # ---------- acting ----------
    def _act(self, case, now, who, cases):
        if not self._open(case) or self.left <= 0:
            return
        self.left -= 1
        try:
            result = self.adapter.do_action(case.action, case.target)
        except Exception as err:               # the arena did not answer: a failed try, not a crash
            result = {"ok": False, "error": repr(err)}
        tries = self.tries[case.key] = self.tries.get(case.key, 0) + 1
        reason = f"{who}: " + "; ".join(case.signs.values())
        self._log({"tick": now, "by": who, "action": case.action, "target": case.target,
                   "signs": case.signs, "result": result})
        if not result.get("ok"):
            if tries >= MAX_TRIES:
                self.done[case.key] = now      # give up on it, so it does not block other actions
            return                             # otherwise it stays open, and the next turn tries again
        self.done[case.key] = now
        self.decisions.append({"tick": now, "action": case.action, "target": case.target, "reason": reason})
        if case.action == "isolate_host":
            self.isolated += 1

    def _log(self, record):
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
