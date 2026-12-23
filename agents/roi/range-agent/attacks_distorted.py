"""All 150 made-up attacks and 40 innocent days, distorted. Usage (next to agent.py): python attacks_distorted.py [-v]"""
import sys, random
from concurrent.futures import ProcessPoolExecutor
sys.path[:0]=["."]
def audit(r):
    if r.get("event_id")!=1: return r
    q={k:v for k,v in r.items() if k not in("image","parent_image","process_id","parent_process_id","user","command_line")}
    return dict(q,event_id=4688,new_process_name=r["image"],parent_process_name=r["parent_image"],new_process_id=r["process_id"],creator_process_id=r["parent_process_id"],subject_user=r["user"],command_line=r["command_line"])
def names(r):
    q=dict(r)
    for k,v in r.items():
        if isinstance(v,str) and k not in("host","timestamp"): q[k]=v.replace("Vendor","Dropbox").replace("\\s.exe","\\Updater64.exe").replace("CORP\\ann","CORP\\j.lee")
    return q
M={"as written":lambda S,R:S,"program starts only in the Windows log":lambda S,R:[[audit(r) for r in s] for s in S],"no connections in Sysmon":lambda S,R:[[r for r in s if r.get("event_id")!=3] for s in S],
   "everything at once":lambda S,R:[[r for s in S for r in s]],"lines in another order":lambda S,R:[R.sample(s,len(s)) for s in S],"other names":lambda S,R:[[names(r) for r in s] for s in S],
   "one line per look":lambda S,R:[[r] for s in S for r in s]}
def job(m):
    import attacks100 as a, attacks30_hard as b, runpy, types
    src=open("attacks20_ai.py",encoding="utf-8").read().rsplit("exec(src.split",1)[0]; g={"__file__":"attacks20_ai.py","__name__":"x"}; exec(src,g); c=types.SimpleNamespace(**g)
    out=[]; won=n=0; touched=[]
    for x,A,I in((a,a.ATTACKS,a.INNOCENT),(b,b.ATTACKS,b.INNOCENT[20:]),(c,c.ATTACKS,c.INNOCENT)):
        for kind,name,taken,steps in A:
            if x is b and not name[:1]=="A": continue
            if x is b and not name[1:3].isdigit(): continue
            S=M[m](list(steps),random.Random(name)); n+=1
            try: free,wrong,_,d=x.result(taken,S)
            except Exception as e: out.append("%s CRASH %r"%(name,e)); continue
            ok=all(free.values()) and not wrong; won+=ok
            if not ok: out.append("%s%s"%(name[:44]," WRONG %s"%wrong[:2] if wrong else " held "+",".join(h for h in free if not free[h])))
        for name,step in I:
            S=M[m]([step],random.Random(name)); d=x.play({},S)[0]
            if d.done: touched.append(name[:30])
    return m,won,n,out,touched
if __name__=="__main__":
    with ProcessPoolExecutor(4) as p:
        for m,won,n,out,t in p.map(job,M):
            print("%-42s beaten %d of %d, innocent touched %d"%(m,won,n,len(t)))
            if "-v" in sys.argv: print("     "+"\n     ".join(out+["touched: "+", ".join(t)]))
