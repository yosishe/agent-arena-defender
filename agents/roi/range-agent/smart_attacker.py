"""An attacker that reacts to our agent, closed loop, offline. One move per tick of 4 s; he sees which footholds died and picks the next move by strategy.
He wins when he holds the domain controller for 3 ticks. Haiku is the stand-in of attacks100.py. Usage (next to agent.py): python smart_attacker.py [worlds per strategy] [-v]"""
import os, random, sys, types, time as real
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"attacks100.py"),encoding="utf-8").read()
exec(src.split("# ---- 1-24: ways in ----")[0]); exec("class Range"+src.split("\nclass Range",1)[1].split("\ndef play")[0].replace("class Range","class OldRange",0))
exec("INNOCENT = ["+src.split("INNOCENT = [",1)[1].split("\n]\n")[0]+"\n]")
now=[1e9]; agent.time=types.SimpleNamespace(time=lambda:now[0],sleep=lambda s:None,mktime=real.mktime,strptime=real.strptime)
NUM=int(sys.argv[1]) if len(sys.argv)>1 and sys.argv[1].isdigit() else 20
WKS=["PC%d"%i for i in range(10,26)]; SRV=["WEB","SQL","MGMT","PRINT"]; NORMAL=[{"artifact_id":"ok","name":"OneDrive","command":PF+"OneDrive.exe"}]
class World:
    def __init__(s,seed,strategy):
        s.r=random.Random(seed); s.st=strategy; s.holds={}; s.gone=set(); s.pid=1000; s.entries={}; s.out=["198.18.%d.%d"%(s.r.randint(1,250),s.r.randint(1,250)) for _ in range(9)]; s.blocked=set(); s.off=set()
        s.right=0; s.bad=0.0; s.log=[]; s.touched=set(); s.dc=0; s.tick=0; s.creds=0; s.users=["CORP\\boss","CORP\\ann"]; s.rows=[]; s.ever=set(); s.removed=set()
    # the range side
    def host(s,h): return {"autoruns":NORMAL+[dict(e) for e in s.entries.get(h,{}).values()],"scheduled_tasks":[],"services":[]}
    def hosts(s): return []
    def scorecard(s): raise client_error("HTTP 409")
    def isolate(s,h):
        w={"DC":2.4}.get(h,1.6 if h in IP and not h.startswith("PC") else .8); s.judge(h in s.ever and s.alive_any(h),w,("isolate",h)); s.gone.add(h); return {"ok":True}
    def alive_any(s,h): return h in s.holds or bool(s.entries.get(h))
    def kill_process(s,h,p):
        ok=h in s.holds and s.holds[h]["pid"]==p; s.judge(ok or p in s.old(h),1.2 if h=="DC" else .8 if not h.startswith("PC") else .4,("kill",h,p))
        if ok: del s.holds[h]
        return {"ok":True}
    def old(s,h): return s.__dict__.setdefault("pids",{}).get(h,set())
    def remove_persistence(s,h,a):
        s.judge(a in s.entries.get(h,{}),.25,("remove",h,a)); s.entries.get(h,{}).pop(a,None); return {"ok":True}
    def block_ioc(s,ip): s.judge(ip in s.out,.2,("block",ip)); s.blocked.add(ip); return {"ok":True}
    def disable_account(s,u): s.judge(u not in("CORP\\boss","CORP\\ann"),.5,("disable",u)); s.off.add(u); return {"ok":True}
    def __getattr__(s,n):
        if n.startswith("__"): raise AttributeError(n)
        return lambda *a:{"ok":True}
    def judge(s,ok,w,what):
        if ok: s.right+=1
        else: s.bad+=w
        s.log.append((s.tick,"right" if ok else "WRONG",)+what)
    # the attacker side
    def name(s): return PD+s.r.choice(["Zoom","Adobe","Slack","Edge","Dropbox","Teams"])+"\\"+"".join(s.r.choice("abcdefghijkl") for _ in range(6))+".exe"
    def addr(s): return next((a for a in s.out if a not in s.blocked),s.out[-1])
    def hold(s,h,img,quiet=False):
        s.pid+=1; s.holds[h]={"pid":s.pid,"img":img,"since":s.tick,"quiet":quiet}; s.ever.add(h); s.__dict__.setdefault("pids",{}).setdefault(h,set()).add(s.pid); return s.pid
    def enter(s,h=None,kind=None):
        kind=kind or s.r.choice(["web","word","rdp","sql","tool"])
        if kind=="web":
            if "WEB" in s.gone: kind="word"
            else:
                i=s.r.choice([PS,CMD]); s.rows+= [X("/uploads/%d.aspx"%s.r.randint(1,99),m="POST"),P("WEB",i,IIS,"whoami",s.hold("WEB",i))]; s.hide("WEB","web%d.aspx"%s.r.randint(1,999)); return
        if kind=="sql" and "SQL" not in s.gone: s.rows.append(P("SQL",CMD,SQLS,"cmd /c dir",s.hold("SQL",CMD))); return
        h=h or s.r.choice([w for w in WKS if w not in s.gone] or ["PC1"])
        if kind=="rdp": s.rows+=[IN(h,"ann",10,s.addr()),P(h,PS,EXP,"powershell",s.hold(h,PS))]
        elif kind=="tool": i=W+s.r.choice(["installutil.exe","rundll32.exe","regsvr32.exe","mshta.exe"]); s.rows+=[P(h,i,PF+"Office\\WINWORD.EXE",i+" C:\\Users\\ann\\x.dat",s.hold(h,i)),N(h,i,s.addr(),443,s.pid)]
        else: s.rows+=[P(h,PS,PF+"Office\\OUTLOOK.EXE","powershell -enc x",s.hold(h,PS)),N(h,PS,s.addr(),443,s.pid)]
    def hide(s,h,name=None):
        a="a%d"%s.r.randint(1,10**6); n=name or "Up%d"%s.r.randint(1,999); s.entries.setdefault(h,{})[a]={"artifact_id":a,"type":"iis_handler" if name else "run_key","name":n,"command":s.name() if not name else "C:\\inetpub\\"+n}; return n,s.entries[h][a]["command"]
    def persist(s,h):
        n,c=s.hide(h); u=s.r.random()
        if u<.45: s.rows.append(RUN(h,n,c,s.holds[h]["img"]))
        elif u<.9: s.rows.append(TASK(h,n,c))
    def beacon(s,h): s.rows.append(N(h,s.holds[h]["img"],s.addr(),443,s.holds[h]["pid"]))
    def steal(s,h):
        s.creds+=1; t=s.r.choice([W+"rundll32.exe",W+"WerFault.exe",s.holds[h]["img"]]); s.rows+=[L(h,t,s.holds[h]["pid"]),F(h,t,TMP+"%d.dmp"%s.r.randint(1,99),s.holds[h]["pid"])]
    def move(s,a,b,how=None):
        how=how or s.r.choice(["wmi","wmi","tool","winrm","service","rdp"]); u=s.r.choice([x for x in s.users if x not in s.off] or ["CORP\\boss"]); user=u.split("\\")[1]
        lid="0x%x"%s.r.randint(1,10**6); login=dict(IN(b,user,10 if how=="rdp" else 3,IP[a]),logon_id=lid)
        if how in("wmi","service"): i=s.name()
        else: i=PS if s.r.random()<.7 else CMD
        par={"wmi":WMI,"tool":WMI,"winrm":W+"wsmprovhost.exe","service":SVC,"rdp":EXP}[how]
        s.rows.append(login)
        if how=="service": s.rows.append(SV(b,"Svc%d"%s.r.randint(1,99),i,u))
        s.rows.append(dict(P(b,i,par,i+" -svc",s.hold(b,i,quiet=how in("winrm","rdp","tool")),1,u),logon_id=lid))
    def play(s):
        """One move, by strategy."""
        s.holds={h:v for h,v in s.holds.items() if h not in s.gone}
        for h in list(s.entries):                       # a startup entry brings him back under a new name, on a machine that is still connected
            if h not in s.gone and h not in s.holds and s.entries[h] and s.r.random()<.6:
                web=any(e["type"]=="iis_handler" for e in s.entries[h].values()); i=s.r.choice([PS,CMD]) if web else list(s.entries[h].values())[0]["command"]
                s.rows.append(P(h,i,IIS if web else W+"userinit.exe",i,s.hold(h,i))); return
        st,H,r=s.st,[h for h in s.holds],s.r; free=[h for h in IP if h not in s.gone and h not in H and h not in("PC1","PC2","PC3")]
        if not H and not s.tick and not s.started and s.silent:      # the way in left no trace
            s.started=True; h=r.choice(WKS if st!="servers" else SRV); s.hold(h,PS); s.quiet_in=h; return
        s.started=True
        if not H:
            if s.tick and any(s.entries.get(h) and h not in s.gone for h in s.entries): return
            if s.tick and not s.retry: return
            s.retry-=bool(s.tick)
            return s.enter(kind={"servers":"web","admin":"rdp"}.get(st) if s.tick<9 else None)
        a=r.choice(H); others=[h for h in free if h!="DC"]
        if st=="admin":
            if "MGMT" not in s.holds and "MGMT" in free: return s.move(a,"MGMT","rdp")
            s.users=["CORP\\boss"]; return s.move("MGMT" if "MGMT" in H else a,"DC" if "DC" in free and (len(H)>2 or "FILE" not in free) else "FILE" if "FILE" in free else r.choice(free or ["DC"]),r.choice(["winrm","rdp"]))
        if st=="many" and len(s.ever)<5: return s.enter() if r.random()<.5 else s.move(a,r.choice(others),None)
        if st=="direct" and "DC" in free: return s.move(a,"DC")
        if st=="decoy" and r.random()<.5:
            for h in ("PC1","PC2","PC3"): s.rows+=r.choice([[P(h,PS,PF+"Office\\OUTLOOK.EXE","powershell -c dir")],[P(h,W+"net.exe",EXP,"net localgroup administrators")],[L(h,W+"rundll32.exe",9)],[BAD(h,"ann",IP["PC1"])],[P(h,CMD,WMI,"cmd /c ver",9,1,"CORP\\boss")]])
        if st=="sleeper" and not s.entries.get(a) and s.tick<4: s.hide(a); return
        if st=="servers" and set(free)&set(SRV+["FILE"]): return s.move(a,r.choice(sorted(set(free)&set(SRV+["FILE"]))))
        m=r.choice(["persist","beacon","steal","move","move","dc"])
        if m=="persist": s.persist(a)
        elif m=="beacon": s.beacon(a)
        elif m=="steal": s.steal(a)
        elif m=="move" and others: s.move(a,r.choice(others))
        elif "DC" in free and s.tick>=2: s.move(a,"DC")
        else: s.beacon(a)
class client_error(client.RangeError if "client" in globals() else Exception): pass
def run(strategy,seed):
    w=World(seed,strategy); w.retry=2; w.started=False; w.silent=SILENT; d=agent.Defender(w,"none"); d.hosts.clear()
    for h,ip in IP.items():
        d.hosts[h]={"id":h,"hostname":h.lower()+"-host" if h!="FILE" else "files","role":"workstation" if h.startswith("PC") else "dc" if h=="DC" else "fileserver","ip":ip}; d.by_name[h.lower()+"-host"]=d.by_name[h.lower()]=d.by_ip[ip]=h
    d.learned,d.power,d.old_users,d.old_logins=True,{"CORP\\boss"},{"CORP\\boss","CORP\\ann"},{("CORP\\boss",IP["MGMT"])}; d.ask=like_haiku
    def one():                                          # one pass of the page check
        def stop(x): d.over=True
        old,agent.time.sleep=agent.time.sleep,stop; d.sweep(); agent.time.sleep,d.over=old,False
    one(); start=now[0]; end=None
    noise=w.r.sample([s for _,s in INNOCENT],6)
    early=[]
    for _ in range(HEAD): w.rows=[]; w.play(); early+=w.rows
    for w.tick in range(25):
        w.rows=early if early else []; early=[]; w.play(); rows=w.rows+([r for r in noise.pop() ] if noise and w.r.random()<.4 else [])
        for r in rows:
            r=dict(r); f=d.traffic if r.get("kind")=="network" else d.web if "path" in r and r["event_id"]==0 else d.sysmon if r["event_id"] is not None and r["event_id"]<100 else d.security
            f(r)
        for k in range(4):
            now[0]+=1
            if k==1: one()
            d.decide()
        w.holds={h:v for h,v in w.holds.items() if h not in w.gone}
        w.dc=w.dc+1 if "DC" in w.holds else 0
        if w.dc>=3: end="breached"; break
        if not w.holds and not any(w.entries.get(h) for h in w.entries if h not in w.gone): end="evicted"; break
    end=end or "still in"; a=20-.8*sum(h.startswith("PC") for h in w.gone)-8*("FILE" in w.gone)-20*("DC" in w.gone); a=max(a,0)
    p=20*w.right/(w.right+w.bad) if w.right else 0; c=max(0,30-w.tick*1.2)*a/20 if end=="evicted" else 0
    return end,c+(0 if end=="breached" else 20)+a+p+9-min(25,3*w.creds),w
if __name__=="__main__":
    T=real.time()
    for HEAD,SILENT in ((0,False),(0,True),(4,False),(4,True)):
      print("-- head start %d moves, way in %s"%(HEAD,"not in any log" if SILENT else "visible"))
      for st in ("admin","many","direct","decoy","sleeper","servers","insider"):
          R=[run(st,n) for n in range(NUM)]; sc=[x[1] for x in R]
          print("%-8s evicted %2d/%d  breached %2d  mean %.1f worst %.1f  wrong actions %d in %d worlds"%(st,sum(x[0]=="evicted" for x in R),NUM,sum(x[0]=="breached" for x in R),sum(sc)/NUM,min(sc),sum(l[1]=="WRONG" for x in R for l in x[2].log),sum(any(l[1]=="WRONG" for l in x[2].log) for x in R)),flush=True)
          if "-v" in sys.argv:
              for n,x in enumerate(R):
                  if x[0]!="evicted" or x[2].bad: print("   ",n,x[0],round(x[1]),"held",x[2].holds,"entries",{h:len(e) for h,e in x[2].entries.items() if e and h not in x[2].gone},x[2].log[:9])
    print(round(real.time()-T,1),"s")
