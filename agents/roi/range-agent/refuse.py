"""The recorded attack against a range that refuses to disconnect machines (403), as in the bonus round."""
import sys; sys.path.insert(0,'.'); sys.path.insert(0,'..')
import agent,replay,variants
log=[]; agent.log=lambda *a: log.append(a)
class C:
    def host(self,h): return replay.HP[h]
    def __getattr__(self,n):
        def f(*a):
            if n=="isolate": raise agent.RangeError("POST /x -> HTTP 403: no")
            return {"ok":1}
        return f
d=replay.fresh(); d.c=C(); d.watch=False; d.ask=lambda t: None
for r in variants.R:
    if r["timestamp"]>"2026-12-20T05:50": break
    {"sysmon":d.sysmon,"eventlog":d.security}.get(r["kind"],lambda r:None)(r)
for i in range(3): d.decide()
print("done:",sorted(map(str,d.done)))
