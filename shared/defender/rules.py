"""Cheap, fixed detectors that run before the model.

Each returns findings: (signal, suggested_action, target). They look at
behavior, not at fixed addresses, because the attacker changes addresses.
"""
from collections import Counter, defaultdict

FAILED_LOGIN_THRESHOLD = 3
SCAN_PORT_THRESHOLD = 5
FANOUT_THRESHOLD = 3
BIG_TRANSFER_BYTES = 20_000_000
KNOWN_PROCESSES = {"chrome.exe", "outlook.exe", "excel.exe", "teams.exe"}


def detect(events):
    findings = []
    ports = defaultdict(set)
    failed = Counter()
    fanout = defaultdict(set)
    for e in events:
        k = e["kind"]
        if k == "conn":
            ports[e["src_ip"]].add(e["port"])
            if str(e["src_ip"]).startswith("host:"):
                fanout[e["src_ip"][5:]].add(e["dst_host"])
        elif k == "auth" and not e["success"]:
            failed[(e["user"], e["src_ip"])] += 1
        elif k == "auth" and e["success"] and failed[(e["user"], e["src_ip"])] >= FAILED_LOGIN_THRESHOLD:
            findings.append(("login after many failures", "disable_account", e["user"]))
        elif k == "group_change" and e["group"].lower().startswith("admin"):
            findings.append(("user added to admins", "disable_account", e["user"]))
        elif k == "proc" and e["name"] not in KNOWN_PROCESSES:
            findings.append(("unknown process", "kill_process", e["name"]))
        elif k == "transfer" and e["bytes"] >= BIG_TRANSFER_BYTES:
            findings.append(("large outbound transfer", "block_ip", e["dst_ip"]))
    for ip, p in ports.items():
        if len(p) >= SCAN_PORT_THRESHOLD and not str(ip).startswith("host:"):
            findings.append(("port scan", "block_ip", ip))
    for (user, ip), n in failed.items():
        if n >= FAILED_LOGIN_THRESHOLD and not str(ip).startswith("10."):
            findings.append(("password guessing", "block_ip", ip))
    for host, dsts in fanout.items():
        if len(dsts) >= FANOUT_THRESHOLD:
            findings.append(("host connecting to many hosts", "isolate_host", host))
    # keep order, drop duplicates
    seen, out = set(), []
    for f in findings:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def weak_signals(events):
    """Hints that are too weak to act on alone, for the model to weigh.

    The fixed detectors above need a lot of evidence in a short window, so a
    quiet attacker stays under them. These look at a longer history and report
    small things in plain words. Nothing here acts by itself.
    """
    hints = []
    failed_by_user = defaultdict(set)
    failed_count = Counter()
    ports = defaultdict(set)
    internal = defaultdict(set)
    sent = Counter()
    for e in events:
        k = e["kind"]
        src = str(e.get("src_ip", ""))
        outside = src and not src.startswith("10.") and not src.startswith("host:")
        if k == "auth" and not e["success"] and outside:
            failed_by_user[e["user"]].add(src)
            failed_count[(e["user"], src)] += 1
        elif k == "conn" and outside:
            ports[src].add(e["port"])
        elif k == "conn" and src.startswith("host:"):
            internal[src[5:]].add(e["dst_host"])
        elif k == "transfer":
            sent[e["dst_ip"]] += e["bytes"]
    for user, ips in failed_by_user.items():
        total = sum(failed_count[(user, ip)] for ip in ips)
        hints.append(f"account {user}: {total} failed logins from outside address(es) {', '.join(sorted(ips))}")
    for ip, p in ports.items():
        if len(p) >= 2:
            hints.append(f"outside address {ip} touched {len(p)} different ports")
    for host, dsts in internal.items():
        hints.append(f"host {host} opened connections to other internal hosts: {', '.join(sorted(dsts))}")
    for ip, total in sent.items():
        if total >= 10_000_000:
            hints.append(f"{total // 1_000_000} MB sent in total to outside address {ip}")
    return hints
