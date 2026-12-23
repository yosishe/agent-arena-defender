"""timing.py with every machine, address, account and domain renamed (Yosi's renamed.py). Usage, from private/v2: python ../renamed_check.py <1|2|3> <seed>"""
import sys,json; sys.path[:0]=[".",".."]
seed=int(sys.argv[2]); sys.argv=sys.argv[:2]
import timing as t
from renamed import Names
hosts=t.load(t.RUN+"meta.jsonl")[0]["hosts"]
n=Names(seed,hosts,json.dumps([t.LOGS,t.PAGES,hosts]))
swap=lambda x: json.loads(n.out(json.dumps(x)))
t.LOGS=swap(t.LOGS); t.PAGES=swap(t.PAGES); hosts=swap(hosts); t.Range.hosts=lambda self: hosts
real={h["id"]:n.back.get(h["id"]) for h in hosts}
acts=[]; t.agent.log=lambda *a: acts.append((a[1],a[2])) if a[0]=="ACTION" else print(*a) if "failed" in str(a[0]) or "skipped" in str(a[0]) else None
import threading,time
d=t.Timed(t.Range(),"none"); t.T=time.time()
threading.Thread(target=d.run,args=(0.5,0),daemon=True).start(); time.sleep(20); d.over=True
print("stage",sys.argv[1],"seed",seed,"->",[(a,real.get(x[0],x[0])) for a,x in acts])
