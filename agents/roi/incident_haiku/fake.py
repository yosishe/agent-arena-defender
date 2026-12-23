"""A deliberately small offline rule on the same JSON Haiku sees. No simulator access."""
import json
from types import SimpleNamespace


def decide(case):
    rows = case["timeline"]
    last = rows[-1]
    normal = last["normal"] or {}
    menu = case["menu"]
    login = next((r for r in reversed(rows) if r.get("success") and r["user"] == case["links"]["account"]), None)
    failures = [r for r in rows if r.get("success") is False]
    programs = [r for r in rows if r["kind"] == "proc" and (r["normal"] or {}).get("program") == 0]

    choice, evidence = "watch", []
    if normal.get("to_address") == 0:
        if login and "contain_chain" in menu:
            choice, evidence = "contain_chain", [login]
        elif programs and "isolate_machine" in menu:
            choice, evidence = "isolate_machine", programs[-1:]
        elif "block_destination" in menu:
            choice = "block_destination"
    elif login and (login["normal"] or {}).get("user_login_from_source") == 0:
        if len(failures) >= 2 or last["kind"] == "group_change":
            choice = "lock_and_isolate" if "lock_and_isolate" in menu else "disable_account"
            evidence = failures[-1:] + [login]
    ids = list(dict.fromkeys(r["id"] for r in evidence + [last]))
    return {"choice": choice, "event_ids": ids}


class FakeClient:
    decide = staticmethod(decide)

    def __init__(self):
        self.messages = self

    def create(self, *, model, system, messages, tools, output_config, tool_choice, max_tokens):
        answer = self.decide(json.loads(messages[0]["content"]))
        block = SimpleNamespace(type="tool_use", name="decide", input=answer)
        return SimpleNamespace(stop_reason="tool_use", content=[block])
