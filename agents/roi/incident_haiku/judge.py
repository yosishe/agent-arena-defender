"""One structured decision. Only code can turn the choice into bound simulator actions."""
import json
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path

haiku = import_module("agents.yossi.claude-code.haiku")
PROMPT = Path(__file__).with_name("prompt.md").read_text(encoding="utf-8")


@dataclass(frozen=True)
class Decision:
    choice: str
    event_ids: tuple
    actions: tuple


def check_answer(case, answer):
    """Reject the whole answer on any error. IDs are local to this question."""
    if not isinstance(answer, dict) or set(answer) != {"choice", "event_ids"}:
        return None
    choice, ids = answer["choice"], answer["event_ids"]
    rows = {e["id"]: e for e in case["timeline"]}
    if not isinstance(choice, str) or choice not in case["menu"]:
        return None
    if not isinstance(ids, list) or not 1 <= len(ids) <= 4 or not all(isinstance(i, str) and i in rows for i in ids):
        return None
    if len(set(ids)) != len(ids) or case["timeline"][-1]["id"] not in ids:
        return None

    cited = [rows[i] for i in ids]
    steps = tuple(map(tuple, case["menu"][choice]["steps"]))
    supported = set()
    for e in cited:
        if e["kind"] == "transfer":
            supported.add(("block_ip", e["dst_ip"]))
        if e["kind"] in ("proc", "transfer", "group_change") or e.get("success"):
            supported.add(("isolate_host", e["host"]))
        if e["kind"] == "group_change" or e.get("success"):
            supported.add(("disable_account", e["user"]))
        if e.get("success") and "from_machine" in e:
            supported.add(("isolate_host", e["from_machine"]))
    if not supported.issuperset(steps):
        return None
    if len(steps) > 1:
        links = case["links"]
        if len(ids) < 2 or not any(
            e.get("success") and e["user"] == links["account"]
            and e.get("from_machine", e["host"]) == links["machine"]
            and (choice != "contain_chain" or e["host"] == links["server"])
            for e in cited
        ):
            return None
    return Decision(choice, tuple(ids), steps)


def ask(client, case, usage=None, effort="low"):
    # ClaudeCodeClient maps structured output to a tool named decide and requires auto.
    schema = {"type": "object", "additionalProperties": False, "required": ["choice", "event_ids"],
              "properties": {"choice": {"type": "string", "enum": list(case["menu"])},
                             "event_ids": {"type": "array", "items": {"type": "string",
                                           "enum": [e["id"] for e in case["timeline"]]}}}}
    tool = {"name": "decide", "description": "Select a response and cite timeline events.",
            "strict": True, "input_schema": schema}
    text = json.dumps(case, separators=(",", ":"))
    try:
        response = client.messages.create(
            model=haiku.MODEL, system=PROMPT, max_tokens=3000, output_config={"effort": effort},
            tools=[tool], tool_choice={"type": "auto"}, messages=[{"role": "user", "content": text}])
        if usage is not None and hasattr(response, "usage"):
            usage.update(tokens_in=response.usage.input_tokens, tokens_out=response.usage.output_tokens)
        if response.stop_reason != "tool_use":
            return None
        calls = [b for b in response.content if b.type == "tool_use"]
        if len(calls) != 1 or calls[0].name != "decide":
            return None
        return check_answer(case, calls[0].input)
    except Exception:  # transport failure, timeout or malformed response
        return None
