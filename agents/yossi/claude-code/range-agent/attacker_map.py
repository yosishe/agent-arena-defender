"""Turns one recording of an undefended attack into a table of what the attacker did, without names or addresses.
usage: python3 attacker_map.py <folder written by record.py>  > map.md      Practice only: never part of agent.py.

It keeps what is unusual inside the recording itself: a kind of behaviour seen on at most 3 machines, or an event that ordinary work here never makes.
Machine, account and address names are replaced (workstation A, account 1, outside 1), so the result may go into Git. Read it before you share it."""
import collections, json, os, re, sys
D = sys.argv[1]
def lines(n):
    p = os.path.join(D, n + ".jsonl")
    return [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()] if os.path.exists(p) else []
rows, meta = lines("logs"), (lines("meta") or [{}])[0]
hosts = meta.get("hosts") or []
base = lambda p: str(p or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
inside = lambda i: str(i or "-").startswith(("10.", "192.168.", "127.", "172.16.", "-", "::", "fe80"))
ROLE, NAME = {}, {}
for h in hosts:
    srv = h.get("role") != "workstation"
    ROLE[h["hostname"]] = ROLE[h.get("ip")] = h["id"] if srv else None
MAKE = collections.defaultdict(dict)
def alias(kind, x):
    d = MAKE[kind]
    return d.setdefault(x, "%s %s" % (kind, chr(65 + len(d)) if kind == "workstation" and len(d) < 26 else len(d) + 1))
IPHOST = {h.get("ip"): h["hostname"] for h in hosts}
def machine(x):
    x = IPHOST.get(x, x)
    return ROLE[x] if ROLE.get(x) else alias("workstation", x) if x in ROLE else str(x)
def account(u):
    u = str(u or "").split("\\")[-1]
    if u.lower() in ("system", "localsystem", "", "-") or u.endswith("$"): return "the system"
    return "Administrator" if u.lower() == "administrator" else alias("service account" if u.lower().startswith("svc") else "account", u)
def place(p):
    p = str(p or "").lower()
    for a, b in ((r"\\users\\[^\\]+\\downloads", "Downloads"), (r"\\appdata\\", "user's AppData"), (r"\\programdata\\", "ProgramData"), (r"\\windows\\temp", "Windows Temp"),
                 (r"\\system32|\\syswow64", "Windows"), (r"\\program files", "Program Files"), (r"\\users\\", "a user folder"), (r"\\sysvol\\", "SYSVOL")):
        if re.search(a, p): return b
    return "elsewhere"
def hide(t):
    t = str(t or "")
    for h in hosts:
        for x in (h["hostname"], h.get("ip")):
            if x: t = re.sub(re.escape(x) + r"(?![\w.])", lambda m: machine(x), t, flags=re.I)
    t = re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", lambda m: "<inside>" if inside(m[0]) else alias("outside", m[0]), t)
    t = re.sub(r"(?i)(\\users\\)[^\\\"' ]+", r"\1<user>", t); t = re.sub(r"(?i)\bcorp\\+([\w.$-]+)", lambda m: account(m[1]), t)
    t = re.sub(r"\\\\+[\w-]+\\+[\w$-]+", "<share>", t); return re.sub(r"\s+", " ", t)[:150].replace("|", "/")
def look(r):
    """(stage, kind of behaviour, what to print). The kind has no names in it, so it can be counted over machines."""
    e, k = r.get("event_id"), r.get("kind")
    i = base(r.get("image") or r.get("new_process_name")); p = base(r.get("parent_image") or r.get("parent_process_name")); where = place(r.get("image") or r.get("new_process_name"))
    if k == "sysmon" and e == 1: return "start", (p, i, where), "%s (%s) started by %s as %s: `%s`" % (i, where, p, account(r.get("user")), hide(r.get("command_line")))
    if k == "sysmon" and e == 3:
        o = r.get("destination_ip"); inn = inside(o)
        return ("search or move", (i, "in", r.get("destination_port")), "%s (%s) contacts %s, port %s" % (i, where, machine(o) if inn else "", r.get("destination_port"))) if inn else \
               ("outside contact", (i, "out"), "%s (%s) contacts %s, port %s" % (i, where, alias("outside", o), r.get("destination_port")))
    if k == "sysmon" and e == 10: return "passwords", (base(r.get("source_image")), base(r.get("target_image")), r.get("granted_access")), "%s reads %s, access %s" % (base(r.get("source_image")), base(r.get("target_image")), r.get("granted_access"))
    if k == "sysmon" and e == 11: return "file", (i, place(r.get("target_filename")), base(r.get("target_filename")).rsplit(".", 1)[-1]), "%s writes a .%s file in %s" % (i, base(r.get("target_filename")).rsplit(".", 1)[-1], place(r.get("target_filename")))
    if k == "sysmon" and e == 13: return "stays", ("reg", 1), "%s writes a startup entry that runs a program in %s" % (i, place(r.get("details")))
    if k == "sysmon" and e == 22: return "lookup", (i, "dns"), "%s looks up an outside name" % i
    if k == "sysmon": return "other", ("sysmon", e), "sysmon event %s" % e
    if k == "eventlog":
        s = r.get("subject_user"); t = r.get("target_user")
        if e == 4688: return "start", (p, i, where), "%s started by %s" % (i, p)
        if e in (4624, 4625): return "login", (e, r.get("logon_type"), account(t).split(" ")[0], bool(ROLE.get(r["host"])), not inside(r.get("ip_address"))), "%s: %s, type %s, from %s" % ("login" if e == 4624 else "failed login", account(t), r.get("logon_type"), machine(r.get("ip_address")) if inside(r.get("ip_address")) else "outside")
        if e == 4672: return "login", (e, account(t).split(" ")[0]), "%s gets admin rights" % account(t)
        if e == 4769: return "tickets", (e, r.get("ticket_encryption")), "%s asks for a login ticket, encryption %s" % (account(t), r.get("ticket_encryption"))
        if e == 4776: return "login", (e, r.get("status")), "%s checked, from %s, status %s" % (account(t), machine(r.get("workstation")), r.get("status"))
        if e in (4698, 7045): return "stays", (e, account(s).split(" ")[0], place(r.get("command") or r.get("image_path"))), "%s created by %s, runs a program in %s" % ("task" if e == 4698 else "service", account(s), place(r.get("command") or r.get("image_path")))
        if e in (4798, 4799): return "search or move", (e,), "%s lists group %s, asked from %s" % (account(s), r.get("group_name"), machine(r.get("caller_machine_ip")))
        return "takes control", (e,), "event %s by %s %s" % (e, account(s), hide(r.get("group") or r.get("object_class") or r.get("attribute") or ""))
    if k == "network":
        o, d = r.get("id.orig_h"), r.get("id.resp_h")
        if r.get("log") == "http": return "outside contact", ("http", r.get("method"), "MSIE" in str(r.get("user_agent")), re.sub(r"\w+", "w", str(r.get("uri")))[:20]), "web request %s, file type .%s, browser text starts %s" % (r.get("method"), str(r.get("uri")).rsplit(".", 1)[-1][:6], str(r.get("user_agent"))[:22])
        if r.get("log") == "conn" and not inside(d): up = (r.get("orig_bytes") or 0) > 10 * max(1, r.get("resp_bytes") or 0) and (r.get("orig_bytes") or 0) >= 1000; return "sends data out" if up else "outside contact", ("conn", up), "sends %s bytes to %s, gets %s" % (r.get("orig_bytes"), alias("outside", d), r.get("resp_bytes"))
        if r.get("log") == "conn": return "search or move", ("conn", r.get("id.resp_p"), bool(ROLE.get(d))), "connection to %s, port %s" % (machine(d), r.get("id.resp_p"))
        return "lookup", ("zeek", r.get("log")), "network %s record" % r.get("log")
    keep = sorted(x for x in r if x not in ("tick", "at", "kind", "_id", "timestamp", "host", "source", "channel"))
    return "source " + str(k), (k, e, tuple(keep), str(r.get("action") or r.get("status") or r.get("rtp"))), hide("event %s: %s" % (e, {x: r[x] for x in keep}))
def who(r): return IPHOST.get(r.get("id.orig_h") or r.get("src_ip") or r.get("client_ip"), r.get("host"))
seen, count = collections.defaultdict(set), collections.Counter()
info = []
for r in rows:
    try: s, b, t = look(r)
    except Exception as x: s, b, t = "unread", ("bad", r.get("kind"), r.get("event_id")), "could not read: %r" % x
    key = (r.get("kind"), s) + b; seen[key].add(who(r)); count[key] += 1; info.append((r, s, key, t))
ALWAYS = {"stays", "takes control", "sends data out"}
odd = [(r, s, t) for r, s, k, t in info if (len(seen[k]) <= 3 and count[k] <= 60) or (s in ALWAYS and "the system" not in t and not (s == "stays" and count[k] > 60))]
start = min((r["timestamp"] for r in rows), default="")
print("# Attack map\n\n%d log lines, %d kept as unusual. Kept lines are candidates: ordinary rare work is among them.\n" % (len(rows), len(odd)))
print("## Lines per source\n\n| Source | Lines | Unusual |\n|---|---|---|")
for k, n in collections.Counter(r.get("kind") for r in rows).most_common(): print("| %s | %d | %d |" % (k, n, sum(r.get("kind") == k for r, _, _ in odd)))
print("\n## Timeline\n\n| Tick | Seconds | World time | Machine | Stage | What | Times |\n|---|---|---|---|---|---|---|")
last, group = None, []
def flush():
    if group: r, s, t = group[0]; print("| %s | %s | %s | %s | %s | %s | %d |" % (r.get("tick", ""), r.get("at", ""), r["timestamp"][5:16].replace("T", " "), machine(who(r)), s, t, len(group)))
for r, s, t in sorted(odd, key=lambda x: (x[0]["timestamp"], x[0].get("_id", 0))):
    k = (who(r), s, re.sub(r"\d+ bytes|workstation \w+|SRV-\w+|DC\w+|gets \d+", "", t), r["timestamp"][:15])
    if k != last: flush(); group = []; last = k
    group.append((r, s, t))
flush()
print("\n## Machine page changes\n\n| Tick | Machine | What changed |\n|---|---|---|")
old = (lines("hosts0") or [{}])[0]
for x in lines("hosts"):
    h = x["h"]; o = old.get(h["id"], {}); note = []
    for f in h:
        if isinstance(h[f], list) and isinstance(o.get(f), list):
            new = len([y for y in h[f] if y not in o[f]]); gone = len([y for y in o[f] if y not in h[f]])
            if new or gone: note.append("%s: %d new, %d gone" % (f, new, gone))
        elif h[f] != o.get(f): note.append("%s changed" % f)
    if note: print("| %s | %s | %s |" % (x.get("tick"), machine(h["hostname"]), "; ".join(note)))
    old[h["id"]] = h
