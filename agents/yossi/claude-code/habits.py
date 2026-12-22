"""What is normal in this office, learned from a recording of ordinary work.

"tar.exe ran" means nothing by itself. "tar.exe ran, and nobody here ever ran it" is a sign.
Without a recording, the agent uses the first ticks of the game as one, which is weaker:
an attacker who is already active then becomes part of "normal".
"""


def facts(e, is_outside):
    """The parts of one event that can be usual or unusual."""
    kind, src = e["kind"], str(e.get("src_ip", ""))
    if kind == "auth":
        out = [("account", e["user"])]
        if e["success"]:
            out.append(("login_from", e["user"], src) if is_outside(src) else ("login_to", e["user"], e["host"]))
            if src.startswith("host:"):
                out.append(("works_at", e["user"], src[5:]))
        return out
    if kind == "conn":
        return [("path", src[5:], e["dst_host"])] if src.startswith("host:") else []
    if kind == "proc":
        return [("program", e["name"])]
    if kind == "transfer":
        return [("upload_to", e["dst_ip"])]
    if kind == "group_change":
        return [("account", e["user"]), ("admin", e["user"])]
    return []


class Habits:
    def __init__(self, recording, is_outside, learn_ticks):
        self.is_outside, self.learn_ticks = is_outside, learn_ticks
        self.recorded = bool(recording)
        self.known = {f for e in recording for f in facts(e, is_outside)}

    def new_in(self, e):
        """The facts in this event that this office never saw before."""
        mine = facts(e, self.is_outside)
        if not self.recorded and e["tick"] <= self.learn_ticks:
            self.known.update(mine)
            return set()
        return {f[0] for f in mine if f not in self.known}
