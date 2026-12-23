"""Saved worlds with new ordinary noise added, first look with nothing learned, then the real learn_normal(). noise.py <world> <noise>  (from a version folder)
noise: none | svchost (as on the new level: 31 machines, 12 addresses, 593 contacts) | hidden (same, and the attacker's own contacts carry svchost too)
       updater (a program in ProgramData does it) | script (powershell does it) | tasks (every machine gets a new task and a new startup entry)"""
import sys,json,random; sys.path[:0]=[".",".."]
import agent; from attacks100 import like_haiku
agent.log=(lambda *a:print("   log",*[str(x)[:150] for x in a])) if "-v" in sys.argv else (lambda *a:None)
w,kind=sys.argv[1:3]; R="../runs/%s/"%w; rnd=random.Random(w+kind)
hosts=json.loads(open(R+"meta.jsonl").readline())["hosts"]; pages=json.loads(open(R+"hosts0.jsonl").readline())
rows=[json.loads(l) for l in open(R+"logs.jsonl",encoding="utf-8")]
SV="C:\\Windows\\System32\\svchost.exe"; IMG={"updater":"C:\\ProgramData\\Contoso\\agent\\contosoagent.exe","script":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}.get(kind,SV)
def stamp(m): d,m=divmod(m,1440); return "2026-11-%02dT%02d:%02d:%02dZ"%(10+d,m//60,m%60,rnd.randint(0,59))
real=[r for r in rows if r["kind"]=="sysmon" and r["event_id"]==3 and not agent.inside(r.get("destination_ip"))]
if kind=="hidden":
    for r in real:
        if agent.base(r["image"]) in agent.SCRIPT or agent.odd(r["image"]): r["image"]=SV
if kind in ("both","quiet"):              # as on the new level: svchost everywhere AND employees who make 156 tasks with three ordinary tools
    many=[("C:\\Windows\\System32\\robocopy.exe D:\\Data E:\\Backup /MIR","NightlyCopy"),("C:\\Windows\\System32\\cleanmgr.exe /sagerun:1","DiskCleanup"),("powershell.exe -File C:\\Scripts\\report.ps1","Report")]
    where=[rnd.sample(hosts,rnd.randint(19,25)) for _ in many]
    for i in range(156):
        j=rnd.randrange(3); h=rnd.choice(where[j]); rows.append({"kind":"eventlog","host":h["hostname"],"timestamp":stamp(rnd.randint(900,3500)),"event_id":4698,"subject_user":h.get("user"),"task_name":"\\"+many[j][1]+str(i),"command":many[j][0]})
if kind=="quiet": rows=[r for r in rows if r["timestamp"]<"2026-11-12T00:00:00Z"]       # the harmless day before the attack
if kind!="none":
    ips=["203.0.113.%d"%i for i in range(1,13)]; who={ip:rnd.sample(hosts,rnd.randint(22,28)) for ip in ips}
    base0=dict(real[0]) if real else {}
    for i in range(593):
        ip=rnd.choice(ips); h=rnd.choice(who[ip]); t=stamp(rnd.randint(900,2879 if kind=="quiet" else 3500))
        if kind=="tasks":
            rows.append({"kind":"eventlog","host":h["hostname"],"timestamp":t,"event_id":4698,"subject_user":"CORP\\svc_deploy","task_name":"\\Contoso\\Inventory%d"%rnd.randint(1,99),"command":"C:\\ProgramData\\Contoso\\inv.exe"})
            rows.append({"kind":"sysmon","host":h["hostname"],"timestamp":t,"event_id":13,"image":"C:\\Windows\\System32\\reg.exe","process_id":rnd.randint(900,30000),"user":"NT AUTHORITY\\SYSTEM","target_object":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\ContosoInv","details":"C:\\ProgramData\\Contoso\\inv.exe"})
        else: rows.append(dict(base0,host=h["hostname"],timestamp=t,image=IMG,process_id=rnd.randint(900,30000),user="NT AUTHORITY\\SYSTEM",source_ip=h["ip"],destination_ip=ip,destination_port=443))
rows.sort(key=lambda r:r["timestamp"])
class C:
    def host(s,h): return pages[h]
    def hosts(s): return []
    def logs(s,kind,offset=0,limit=100,event_id=None,**k): return {"results":[r for r in rows if r["kind"]==kind and event_id in (None,r.get("event_id"))][offset:offset+limit]}
    def __getattr__(s,n): return lambda *a,**k:{"ok":True}
def run(T):
    d=agent.Defender(C(),"none",False); d.ask=like_haiku
    for h in hosts:
        h=dict(h,isolated=False,encrypted=False); d.hosts[h["id"]]=h; d.by_ip[h.get("ip")]=h["id"]
        for n in (h["id"],h["hostname"]): d.by_name[n.lower()]=h["id"]
    out=[]; F={"sysmon":d.sysmon,"eventlog":d.security,"network":d.traffic}
    def act(label):
        b=set(d.done); d.decide(); out.extend((label,)+a for a in d.done if a not in b)
        if "-w" in sys.argv:
            for x in d.done:
                if x not in b and x[0]=="isolate": print("     ",T[8:16],label,x[1],{n:(v,t[:95]) for n,(v,t) in d.cases[x[1]].signs.items()})
    def feed(rs):
        for k in F:
            if k!="network" and hasattr(d,"meet"): [d.meet(r) for r in rs if r["kind"]==k]
            for r in rs:
                if r["kind"]==k: F[k](r)
    old=[r for r in rows if r["timestamp"]<=T]
    feed([r for r in old if r["kind"]=="sysmon"][-800:]); act("look")
    for _ in d.learn_normal(): pass
    feed([r for r in old if r["kind"]!="sysmon"][-800:]); act("learned"); act("learned")
    step=[]; hour=""
    for r in [r for r in rows if r["timestamp"]>T][:4000]+[{"timestamp":"9"}]:
        if r["timestamp"][:15]!=hour: feed(step); act("later"); step=[]; hour=r["timestamp"][:15]
        if "kind" in r: step.append(r)
    return out
for T in (("2026-11-11T18:00:00Z","2026-11-11T21:00:00Z") if kind=="quiet" else ("2026-11-12T00:30:00Z","2026-11-12T04:30:00Z")):
    o=run(T); cut=[a for a in o if a[1]=="isolate"]
    print("%-9s %-8s %s cut off %2d: %s | others %d: %s"%(w,kind,T[11:16],len(cut)," ".join(a[0][0]+":"+a[2] for a in cut[:9]),len(o)-len(cut)," ".join("%s:%s"%(a[1][:7],a[2]) for a in o if a[1]!="isolate")[:110]))
