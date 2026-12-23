"""Replays a saved run through agent.py's detection, offline: no range calls, no model calls. Prints when each case appears."""
import sys,json,glob; sys.path.insert(0,'.')
import agent
class NoCalls:
    def host(self,h): return HP[h]
HP=json.loads(open(f"../runs/run1/hosts0.jsonl").readline())
OLD={"4624":1000,"4672":200,"7045":300,"4769":300}   # as many old lines as the agent reads; the rest is judged
past=lambda ev: json.load(open(f"../baseline/eventlog-{ev}.json"))
past_net=lambda: json.load(open("../baseline/network-None.json"))
def fresh():
    d=agent.Defender(NoCalls(),"none",True)
    for h in HP.values():
        d.hosts[h["id"]]=h; d.by_name[h["hostname"].lower()]=h["id"]; d.by_name[h["id"].lower()]=h["id"]; d.by_ip[h["ip"]]=h["id"]
    for ev,n in OLD.items(): d.learn_security(past(ev)[:n])
    d.learned=True; return d
if __name__=="__main__":
    agent.log=lambda *a:None
    d=fresh(); rows=sorted((json.loads(l) for l in open(sys.argv[1],encoding="utf-8")),key=lambda r:r["timestamp"]); last={}
    for r in rows:
        if r["kind"]=="sysmon": d.sysmon(r)
        elif r["kind"]=="eventlog": d.security(r)
        elif r["kind"]=="network": d.traffic(r)
        for h,k in d.cases.items():
            s=(tuple(k.signs),tuple(k.c2))
            if k.signs and last.get(h)!=s and len(d.ransom)<1: last[h]=s; print(r["timestamp"][8:19],h,"STRONG" if k.strong() else "weak",k.weight(),list(k.signs),list(k.c2))
    for k,o in d.options(): print(k.host,[(a,x) for a,x,_ in o])
    print("backdoors",d.backdoors,"ransom",sorted(d.ransom)[:5])
    # normal samples: every case here would be a false one
    q=fresh(); n=0
    for f in ("1","3","10","11","22"):
        for r in json.load(open(f"../baseline/sysmon-{f}.json")): q.sysmon(r); n+=1
    for f in ("4698","7045","4624","4769"):
        for r in past(f)[OLD.get(f,0):]: q.security(r); n+=1
    print("normal lines",n,"-> strong cases",[ (h,list(k.signs)) for h,k in q.cases.items() if k.strong()],"asked about",len(q.options()))
    for r in past_net(): q.traffic(r); n+=1
    print("with network lines",n,"asked about",len(q.options()))
    import collections; print(collections.Counter(s for k in q.cases.values() for s in k.signs))
