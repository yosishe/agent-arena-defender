"""Harmless days in a saved world, many moments: which cases are shown to Haiku, and which of them its instructions tell it to act on. calm.py <world>"""
import sys,collections; w=sys.argv[1]; src=open("../noise.py",encoding="utf-8").read().split("\nfor T in")[0]
sys.argv=["noise.py",w,"none"]; exec(src)
D=agent.Defender; asked=collections.Counter(); act=collections.Counter(); n=0
def ask(self,text):
    global asked
    import re
    for part in text.split("CASE ")[1:]:
        s=[(m[1],m[2] or "",m[3][:110]) for m in re.finditer(r"^- ([a-z' ]+?)(?: \((RARE|ORDINARY)\))?: (.*)$",part,re.M)]
        plain=[x for x in s if x[1]!="ORDINARY"]; asked[1]+=1
        if any(x[1]=="RARE" for x in s) or len(plain)>=2: act[(part.split()[0],tuple(sorted(x[0]+("!" if x[1]=="RARE" else "") for x in plain)),tuple(x[2] for x in plain))]+=1
    return {"options":[],"why":""}
first=min((r["timestamp"] for r in rows if r["kind"]=="eventlog"),default="")
start=[r["timestamp"] for r in rows if r["kind"]=="sysmon"]
for T in ["2026-11-11T%02d:%02d:00Z"%(h,m) for h in range(17,24) for m in (0,30)]:
    if T<start[0]: continue
    d=D(C(),"none",False); d.ask=lambda t:ask(d,t); n+=1
    for h in hosts:
        h=dict(h,isolated=False,encrypted=False); d.hosts[h["id"]]=h; d.by_ip[h.get("ip")]=h["id"]
        for q in (h["id"],h["hostname"]): d.by_name[q.lower()]=h["id"]
    old=[r for r in rows if r["timestamp"]<=T]
    C.logs=lambda s,kind,offset=0,limit=100,event_id=None,**k:{"results":[r for r in old if r["kind"]==kind and event_id in (None,r.get("event_id"))][offset:offset+limit]}
    F={"sysmon":d.sysmon,"eventlog":d.security,"network":d.traffic}
    def feed(rs):
        for k in F:
            if k!="network": [d.meet(r) for r in rs if r["kind"]==k]
            for r in rs:
                if r["kind"]==k: F[k](r)
    feed([r for r in old if r["kind"]=="sysmon"][-800:]); d.decide()
    for _ in d.learn_normal(): pass
    feed([r for r in old if r["kind"]!="sysmon"][-800:]); d.decide(); d.decide()
print("%s moments %d questions %d would act on %d"%(w,n,asked[1],sum(act.values())))
for (h,s,t),c in act.most_common(8): print("    ",c,h,s,t)
