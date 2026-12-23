"""How long until the first decision? Runs agent.py against a stand-in range fed with our recorded, undefended attack.
No range, no model. The delays are a model fitted to live runs 4, 8 and 9: every request takes a moment, big answers queue up.
Usage, from private/v2: python timing.py <machines taken: 1, 2 or 3> [seconds until the attack shows up] [nolearn]"""
import sys,json,time,threading; sys.path.insert(0,'.')
import agent
TRIP,ROW,PAGE,HAIKU=0.4,0.0017,0.1,1.9
RUN="../runs/run1/"; load=lambda p:[json.loads(l) for l in open(p,encoding="utf-8")]
UNTIL={"1":"2026-12-19T22:00","2":"2026-12-20T03:00","3":"2026-12-20T05:50"}[sys.argv[1]]; QUIET="2026-12-19T18:23"
SHOWS=float(sys.argv[2]) if len(sys.argv)>2 else 0
PAGES=load(RUN+"hosts0.jsonl")[0]; TAKEN=[c["h"] for c in load(RUN+"hosts.jsonl")][:int(sys.argv[1])]
PAGES.update({i:h for i,p in PAGES.items() for h in TAKEN if h.get("hostname")==p.get("hostname")})
def old(name,n): return [dict(r,_id="old%s%d"%(name,i),timestamp="2026-01-01T00:00:00Z") for i,r in enumerate(json.load(open("../baseline/%s.json"%name))[:n])]
LOGS={"sysmon":old("sysmon-1",1000)+old("sysmon-3",1500),"network":old("network-None",500)*2,
      "eventlog":sum((old("eventlog-%d"%ev,n) for ev,n in ((4624,1000),(4672,200),(7045,300),(4769,500))),[])}
for r in load(RUN+"clean.jsonl"):
    if r["kind"] in LOGS: LOGS[r["kind"]].append(r)
T=time.time()
class Range:
    line=threading.Lock()
    def wait(self,work):
        time.sleep(TRIP)
        with self.line: time.sleep(work)
    def hosts(self): self.wait(0.02); return load(RUN+"meta.jsonl")[0]["hosts"]
    def host(self,h): self.wait(PAGE); return PAGES[h]
    def logs(self,kind,since="",offset=0,limit=100,event_id=None,count_only=False):
        until=UNTIL if time.time()-T>=SHOWS else QUIET
        rows=[r for r in LOGS[kind] if since<=r["timestamp"]<until and event_id in (None,r.get("event_id"))]
        rows.sort(key=lambda r:r["timestamp"])
        if count_only: self.wait(0.02); return {"count":len(rows)}
        rows=rows[offset:offset+limit]; self.wait(len(rows)*ROW); return {"results":rows}
    def scorecard(self): raise agent.RangeError("409 still running")
    def __getattr__(self,name):
        def act(*a): self.wait(0.02); return {"ok":True}
        return act
class Timed(agent.Defender):
    asked=0
    def ask(self,text):
        t=time.time()-T; self.asked+=1; time.sleep(HAIKU); n=text.count("\n%d. "%1) and max(i for i in range(1,60) if "\n%d. "%i in text)
        print("asked at %.1f s, answer at %.1f s, %d options, machines %s"%(t,time.time()-T,n,[l.split()[1] for l in text.split("\n") if l.startswith("CASE")]))
        return {"options":list(range(1,n+1)),"why":"test"}
if __name__=="__main__":
    acts=[]; agent.log=lambda *a: (acts.append((time.time()-T,a[1],a[2])) if a[0]=="ACTION" else print("  %.1f s learned"%(time.time()-T)) if str(a[0]).startswith("normal") else print(*a) if "failed" in str(a[0]) or "skipped" in str(a[0]) else None)
    d=Timed(Range(),"none")
    if "nolearn" in sys.argv: d.learn_normal=lambda: None
    threading.Thread(target=d.run,args=(0.5,0),daemon=True).start(); time.sleep(22); d.over=True
    for t,a,x in acts: print("  %.1f s %s %s"%(t,a,x))
