"""The one place that talks to the outside world.

On the day, write OrganizersAdapter with the same three methods on top of the
organizers' API, and leave everything else as it is.
"""


class PracticeAdapter:
    def __init__(self, sim):
        self.sim = sim

    def fetch_logs(self, since: int):
        return self.sim.query_logs(since=since)

    def do_action(self, action: str, target: str) -> dict:
        return self.sim.take_action(action, target)

    def list_actions(self):
        return self.sim.list_actions()

    def now(self) -> int:
        return self.sim.tick


class OrganizersAdapter:
    """Fill in on Wednesday once we see the starter agent and the log API."""

    def fetch_logs(self, since: int):
        raise NotImplementedError

    def do_action(self, action: str, target: str) -> dict:
        raise NotImplementedError

    def list_actions(self):
        raise NotImplementedError

    def now(self) -> int:
        raise NotImplementedError
