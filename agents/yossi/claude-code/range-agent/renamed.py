"""Shows the agent a different company: every machine, id, address, account, domain and attacker file gets a new name on the way out, and the
real one on the way back in. An agent that remembers names from our recording fails here; one that knows how an attacker works does not.
Offline testing only. Put it between your stand-in range and the agent:
    names = Names(seed, hosts, text, extra=["AttackerProgram", "SecondStageFile"])     text = all log lines and machine pages as one JSON string
    body_to_agent = names.out(body);  path_and_body_from_agent = names.back_in(body)
Do not pass requests to the model through it. Run two or three seeds: a pass on one can be luck."""
import random, re

IP = r"\d{1,3}(?:\.\d{1,3}){3}"


class Names:
    def __init__(self, seed, hosts, text, extra=()):
        rnd, m = random.Random(seed), {}
        word = lambda n=6: "".join(rnd.choice("bcdfghklmnprstvz") + rnd.choice("aeiou") for _ in range(n // 2))
        for h in hosts:
            m[h["hostname"]] = "%s-%d" % (word().upper(), rnd.randrange(100, 999))
            m[h["id"]] = "h%05x" % rnd.randrange(16 ** 5)
        net = "172.%d." % rnd.randrange(16, 31)
        for ip in sorted(set(re.findall(r"\b%s\b" % IP, text))):
            if ip.startswith("10."):
                m[ip] = net + ".".join(ip.split(".")[2:])
            elif not ip.startswith(("127.", "0.", "255.", "224.", "239.")):
                m[ip] = "%d.%d.%d.%d" % (rnd.choice([23, 45, 52, 81, 104, 151, 188, 203]), rnd.randrange(256), rnd.randrange(256), rnd.randrange(1, 255))
        for domain, user in sorted(set(re.findall(r'"([A-Z][A-Z0-9-]+)\\\\([\w.-]+)"', text))):
            if " " in domain or domain in ("NT", "BUILTIN"):
                continue
            m.setdefault(domain, word().upper())
            if user.lower() not in ("administrator", "system"):
                m.setdefault(user, ("svc-" if user.startswith("svc") else "") + word(8))
        for x in extra:
            m[x] = word(8)
        self.m, self.back = m, {b: a for a, b in m.items()}
        assert len(self.back) == len(m), "two names became the same: take another seed"
        self.token = re.compile(r"\d+(?:\.\d+){3}|[A-Za-z0-9_-]+")

    def out(self, text):
        return self.token.sub(lambda x: self.m.get(x[0], x[0]), text)

    def back_in(self, text):
        return self.token.sub(lambda x: self.back.get(x[0], x[0]), text)


if __name__ == "__main__":
    import json
    t = json.dumps([{"host": "PC-ONE", "ip": "10.9.1.7", "user": "ACME\\svc_x", "image": "C:\\ProgramData\\Bad.exe", "to": "8.8.8.8"}])
    n = Names(3, [{"id": "W1", "hostname": "PC-ONE"}], t, ["Bad"])
    o = n.out(t)
    assert n.back_in(o) == t and not any(x in o for x in ("PC-ONE", "10.9.1.7", "ACME", "svc_x", "Bad", "8.8.8.8")), o
    print("ok", o)
