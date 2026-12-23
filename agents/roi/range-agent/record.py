"""Records one attack without defending: every new log line, every host change, score per tick. Stops at $6 or 40 min."""
import sys,os,json,time,urllib.request
sys.path.insert(0,"..")
import env
from concurrent.futures import ThreadPoolExecutor
from starter_kit.client import RangeClient,RangeError
out=sys.argv[1]; CAP=6.0; c=RangeClient(env.API,token=env.TOKEN)
KINDS=("sysmon","eventlog","defender","dnsserver","network","firewall","weblogs","linux")
def spend():
    r=urllib.request.urlopen(urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"]+"/key/info",headers={"x-api-key":os.environ["ANTHROPIC_API_KEY"]}),timeout=20)
    return json.loads(r.read())["info"]["total_spend"]
def w(n,o):
    with open(f"{out}/{n}.jsonl","a",encoding="utf-8") as f: f.write(json.dumps(o)+"\n")
def newest(k):
    r=c.logs_latest(k,1)["results"]; return r[0]["timestamp"] if r else ""
if c.score()["ticks"]!=0: raise SystemExit("someone already started an attack; not touching it")
ex=ThreadPoolExecutor(6)
t0=max(ex.map(newest,KINDS)); s0=spend(); ids=[h["id"] for h in c.hosts()]
base=dict(zip(ids,ex.map(c.host,ids))); w("hosts0",base); w("meta",{"t0":t0,"spend0":s0,"stats0":c.stats(),"hosts":c.hosts()})
seen=set(); off={k:0 for k in KINDS}; last={k:json.dumps(v,sort_keys=True) for k,v in base.items()}
print("start",c.start_attack(),"t0",t0,flush=True); T=time.time(); tick=-1; n=0
def pull(k):
    got=0
    while True:
        r=c.logs(k,since=t0,offset=off[k],limit=1000)["results"]; off[k]+=len(r)
        for e in r:
            if e["_id"] not in seen: seen.add(e["_id"]); w("logs",{"tick":tick,"at":round(time.time()-T,1),"kind":k,**e}); got+=1
        if len(r)<1000: return got
def snap(i):
    h=c.host(i); j=json.dumps(h,sort_keys=True)
    if j!=last[i]: last[i]=j; w("hosts",{"tick":tick,"at":round(time.time()-T,1),"h":h})
over=False
while time.time()-T<2400:
    n+=1
    try:
        s=c.score()
        if s["ticks"]!=tick:
            tick=s["ticks"]; m=spend()-s0; w("score",{"at":time.time()-T,"spend":m,**s}); print(f"{time.time()-T:.0f}s tick {tick} enc {s['encrypted_hosts']} avail {s['availability_now']} ${m:.2f}",flush=True)
            if m>CAP: print("spending cap",c.stop_attack()); break
        list(ex.map(snap,ids)); list(ex.map(pull,KINDS))
        try: card=c.scorecard(); w("card",card); print("OVER",json.dumps(card)[:2500],flush=True); break
        except RangeError as e:
            if "409" not in str(e): print(e,flush=True)
    except Exception as e: print("ERR",repr(e)[:200],flush=True)
    time.sleep(1)
else: print("time limit",c.stop_attack())
for k in KINDS: off[k]=0
print("late rows",sum(ex.map(pull,KINDS))); list(ex.map(snap,ids)); print("spent",round(spend()-s0,3))
