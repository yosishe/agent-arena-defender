"""All made-up attacks and innocent days inside heavy ordinary noise, nothing learned beforehand. noisy.py [-v]  (from a version folder)
crowd: svchost goes outside everywhere, employees make tasks (the new level) | entries: also ordinary software that writes startup entries and tasks in ProgramData
hidden: entries, and the attacker's own outside contacts carry svchost.exe | shared: entries, and he uses an address that many employees' browsers use"""
import sys,random,types; from concurrent.futures import ProcessPoolExecutor
sys.path[:0]=["."]
def job(kind):
    import attacks100 as a, attacks30_hard as b, agent
    src=open("attacks20_ai.py",encoding="utf-8").read().rsplit("exec(src.split",1)[0]
    import attacks20_ai as c
    agent.log=lambda *x:None; out=[]; won=n=0; wrongs=0; touched=[]
    for x,A,I in((a,a.ATTACKS,a.INNOCENT),(b,b.ATTACKS,b.INNOCENT[20:]),(c,c.ATTACKS,c.INNOCENT)):
        IP=x.IP; H=list(IP); SV=x.W+"svchost.exe"; HIS={x.E,x.E2}
        def noise(rnd,center,k,x=x,H=H):
            rows=[]
            def at(r):
                m=center+rnd.randint(-240,240) if k==1 else center+rnd.randint(-20,20); m=max(1,m); r["timestamp"]="2026-12-23T%02d:%02d:%02dZ"%(min(23,m//60),m%60,rnd.randint(0,59)); r["_n"]=1; rows.append(r)
            m0=x.clock[0]; ips=["151.101.%d.%d"%(i,i+3) for i in range(1,13)]; q=1 if k==1 else 8
            for ip in ips:
                for h in rnd.sample(H,18 if k==1 else 2): at(x.N(h,SV,ip,443,rnd.randint(9000,30000),"NT AUTHORITY\\SYSTEM"))
            for _ in range(60//q):
                h=rnd.choice(H); j=rnd.randrange(3); at(x.TASK(h,["BackupDocs","Cleanup","Report"][j]+str(rnd.randint(1,99)),[x.W+"robocopy.exe C:\\Users\\ann\\Documents \\\\files\\backup",x.W+"cleanmgr.exe /sagerun:1",x.PS+" -File C:\\Scripts\\report.ps1"][j],"CORP\\u%d"%rnd.randint(1,9)))
            for _ in range(40//q): at(x.P(rnd.choice([h for h in H if h.startswith("PC")]),x.PS,x.PF+"Microsoft Office\\WINWORD.EXE","powershell Get-HotFix",rnd.randint(9000,30000)))
            for _ in range(20//q): at(x.L(rnd.choice(H),x.W+"rundll32.exe",rnd.randint(9000,30000)))
            if kind!="crowd":
                for v in ("Contoso\\Agent\\agent.exe","Fabrikam\\Sync\\sync.exe"):
                    for h in rnd.sample(H,18 if k==1 else 1): at(x.RUN(h,v.split("\\")[0],x.PD+v,x.W+"reg.exe")); at(x.TASK(h,v.split("\\")[0]+"Upd",x.PD+v,"NT AUTHORITY\\SYSTEM"))
            x.clock[0]=m0; return rows
        def play(taken,steps,x=x,IP=IP):
            rnd=random.Random(str(len(steps))+str(sorted(taken))); d=agent.Defender(None,"none"); fd=d.__class__
            for h,ip in IP.items():
                d.hosts[h]={"id":h,"hostname":h.lower()+"-host" if h!="FILE" else "files","role":x.ROLE.get(h,"workstation"),"ip":ip}
                d.by_name[h.lower()+"-host"]=d.by_name[h.lower()]=d.by_ip[ip]=h
            d.power,d.old_users,d.old_logins={"CORP\\boss"},{"CORP\\boss","CORP\\ann"},{("CORP\\boss",IP["MGMT"])}; d.learned=False
            for ip in("140.82.112.3","142.250.80.4"): d.staff_use[ip]={"a","b","c","d"}
            d.c,d.ask=x.Range(taken),x.like_haiku; first=None
            def stop(_): d.over=True
            agent.time.sleep=stop; d.sweep(); agent.time.sleep=lambda *_:None; d.over=False
            pre=noise(rnd,600,1)
            def feed(rs):
                rs=[dict(r) for r in rs]
                if kind=="hidden":
                    for r in rs:
                        if not r.get("_n") and r.get("event_id")==3 and r.get("destination_ip") in HIS: r["image"]=SV
                for r in rs:
                    if hasattr(d,"meet") and r.get("event_id") in(3,13,4698): d.meet(r)
                for r in rs:
                    f=d.traffic if r.get("kind")=="network" else d.web if "path" in r and r["event_id"]==0 else d.sysmon if r["event_id"] is not None and r["event_id"]<100 else d.security
                    f(r)
            for i,step in enumerate(steps,1):
                t=[r["timestamp"] for r in step if r.get("timestamp")]; mid=int(t[0][11:13])*60+int(t[0][14:16]) if t else 600
                feed((pre if i==1 else [])+noise(rnd,mid,2)+list(step))
                d.save_what_is_left(); d.decide()
                if not d.learned:
                    d.learned=True; d.normal_out.update({x.CHROME.lower():50,SV.lower():235}); late,d.later=getattr(d,"later",[]),[]
                    for r in late: d.sysmon(r)
                d.decide(); d.decide()
                if d.done and first is None: first=i
            return d,first
        x.play=play
        for K,name,taken,steps in A:
            if x is b and not(name[:1]=="A" and name[1:3].isdigit()): continue
            n+=1
            try: free,wrong,_,d=x.result(taken,steps)
            except Exception as e: out.append("%s CRASH %r"%(name,e)); continue
            ok=all(free.values()) and not wrong; won+=ok; wrongs+=sum(w[0]=="isolate" for w in wrong)
            if not ok: out.append("%s%s"%(name[:46]," WRONG %s"%wrong[:3] if wrong else " held "+",".join(h for h in free if not free[h])))
        for name,step in I:
            d=x.play({},[step])[0]
            if d.done: touched.append(name[:30]+" "+str(sorted(d.done)[:2]))
    return kind,won,n,wrongs,out,touched
if __name__=="__main__":
    with ProcessPoolExecutor(3) as p:
        for k,won,n,wr,out,t in p.map(job,("crowd","entries","hidden")):
            print("%-8s beaten %d of %d, healthy machines disconnected %d, innocent days touched %d of 40"%(k,won,n,wr,len(t)))
            if "-v" in sys.argv: print("     "+"\n     ".join(out+["touched: "+"; ".join(t)]))
