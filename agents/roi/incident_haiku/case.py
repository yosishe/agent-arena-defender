"""Turn a chronological log prefix ending at a trigger into one bounded question."""
from collections import Counter, defaultdict
from ipaddress import ip_address, ip_network

FIELDS = {
    "auth": ("user", "host", "src_ip", "success"),
    "conn": ("src_ip", "dst_host", "port"),
    "proc": ("host", "user", "name"),
    "transfer": ("host", "dst_ip", "bytes"),
    "group_change": ("user", "group", "host"),
}


def _normal(e, history):
    """Counts of comparable behaviour, even when an exact event never recurs."""
    kind = e["kind"]
    rows = history[kind]
    if kind == "auth":
        ok = [r for r in rows if r["success"] and r["user"] == e["user"]]
        return {"user_login_from_source": sum(r["src_ip"] == e["src_ip"] for r in ok),
                "user_login_to_host": sum(r["host"] == e["host"] for r in ok)}
    if kind == "transfer":
        sizes = [r["bytes"] for r in rows if r["dst_ip"] == e["dst_ip"]]
        return {"to_address": len(sizes), "largest_bytes": max(sizes, default=0)}
    if kind == "proc":
        return {"program": sum(r["name"] == e["name"] for r in rows),
                "by_user": sum(r["name"] == e["name"] and r["user"] == e["user"] for r in rows)}
    if kind == "group_change":
        return {"group_on_host": sum(r["host"] == e["host"] and r["group"] == e["group"] for r in rows)}
    path = [r for r in rows if r["src_ip"] == e["src_ip"] and r["dst_host"] == e["dst_host"]]
    return {"same_path": len(path), "same_path_and_port": sum(r["port"] == e["port"] for r in path)}


def _menu(links, challenge, done):
    account = ("disable_account", links["account"])
    machine = ("isolate_host", links["machine"])
    server = ("isolate_host", links["server"])
    block = ("block_ip", links["destination"])
    score = challenge["scoring"]
    menu = {}
    for name, steps in (("watch", ()), ("block_destination", (block,)), ("disable_account", (account,)),
                        ("isolate_machine", (machine,)), ("lock_and_isolate", (account, machine)),
                        ("contain_chain", (account, machine, server))):
        if any(not target or not challenge["actions"][action]["allowed"]
               or target in challenge["network"]["never_touch"] or (action, target) in done
               for action, target in steps):
            continue
        menu[name] = {"steps": steps, "cost": len(steps) * score["any_action"],
                      "extra_if_all_wrong": sum(score["wrong_action"][a] for a, _ in steps),
                      "max_downtime_per_tick": len(steps) * score["downtime_per_tick"]}
    return menu


def prepare(recording, challenge):
    networks = [ip_network(n) for n in challenge["network"]["office_networks"]]

    def outside(value):
        try:
            ip = ip_address(value)
        except ValueError:
            return False
        return all(ip not in net for net in networks)

    history, desks = defaultdict(list), defaultdict(Counter)
    for e in recording:
        if e["kind"] in challenge["log_kinds"]:
            history[e["kind"]].append(e)
            if e["kind"] == "auth" and e["success"] and not str(e["src_ip"]).startswith("host:") and not outside(e["src_ip"]):
                desks[e["src_ip"]][e["host"]] += 1
    return history, desks, outside


def build_case(events, recording, challenge, done=(), *, prepared=None):
    """Last event is a transfer, successful login, process or group change. No game state."""
    history, desks, outside = prepared or prepare(recording, challenge)

    now = events[-1]["tick"]
    rows = []
    for e in events:
        if e["kind"] not in challenge["log_kinds"] or not now - 24 < e["tick"] <= now:
            continue
        row = {k: e[k] for k in ("tick", "kind", *FIELDS[e["kind"]])}
        if "note" in e:
            row["note"] = str(e["note"])[:100]
        src = str(e.get("src_ip", ""))
        if src.startswith("host:"):
            row["from_machine"] = src[5:]
        elif src in desks:
            host, count = desks[src].most_common(1)[0]
            if host != e.get("host") and count >= max(3, .6 * desks[src].total()):
                row.update(from_machine=host, inferred=True, desk_logins=count, source_logins=desks[src].total())
        rows.append(row)

    focus = rows[-1]
    host = focus["host"]
    user = focus.get("user")
    logins = [e for e in rows if e["kind"] == "auth" and e["success"]]
    candidates = [e for e in logins if e["host"] == host and (not user or user == e["user"])]

    def connection(login):
        for e in reversed(rows[:rows.index(login)]):
            if login["tick"] - e["tick"] > 2:
                break
            if e["kind"] == "conn" and e["src_ip"] == login["src_ip"] and e["dst_host"] == host:
                return e

    def strength(e):
        # Prefer corroborated movement or unusual entry over a coincidental later login.
        unusual = bool(history.get("auth")) and not _normal(e, history)["user_login_from_source"]
        return (bool(connection(e)) and "from_machine" in e, unusual, outside(e["src_ip"]), e["tick"])

    candidates.sort(key=strength, reverse=True)
    login = focus if focus.get("success") else next(iter(candidates), None)
    if login:
        user = login["user"]
    machine = login.get("from_machine", host) if login else host
    server = host if machine != host else None
    entry = next((e for e in reversed(logins) if server and e["host"] == machine and e["user"] == user
                  and rows.index(e) < rows.index(login)), None)
    dst = focus.get("dst_ip")
    links = {"machine": machine, "account": user, "server": server,
             "destination": dst if dst and outside(dst) else None}

    # Reserve the login links even in a burst of irrelevant traffic on a shared server.
    keep = [focus, login, entry]
    if login:
        keep.append(connection(login))
        if focus["kind"] == "transfer":
            keep += candidates[1:2]
        start = entry or login
        keep += [e for e in rows[:rows.index(start)] if e["kind"] == "auth" and not e["success"]
                 and e["src_ip"] == start["src_ip"] and e["user"] == user][-3:]
    keep += [e for e in rows if e["kind"] in ("proc", "group_change") and e["host"] in (machine, host)
             and (not user or e["user"] == user)][-2:]
    keep += [e for e in rows if e["kind"] == "transfer" and e["host"] in (machine, host)][-2:]
    if focus["kind"] == "transfer" and history.get("proc"):
        keep += [e for e in rows if e["kind"] == "proc" and e["host"] == host
                 and not _normal(e, history)["program"]][-1:]
    timeline = []
    for e in rows:
        if any(e is picked for picked in keep):
            timeline.append(dict(e, id=f"E{len(timeline)+1}", normal=_normal(e, history) if history.get(e["kind"]) else None))
    return {"normal_sample_events": sum(map(len, history.values())), "links": links,
            "done": list(done), "menu": _menu(links, challenge, done), "timeline": timeline}
