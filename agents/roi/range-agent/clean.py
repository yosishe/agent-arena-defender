import sys,time,json; sys.path.insert(0,'..'); import env
from concurrent.futures import ThreadPoolExecutor
from starter_kit.client import RangeClient
c=RangeClient(env.API,token=env.TOKEN); run=sys.argv[1]; since=json.loads(open(f"../runs/{run}/meta.jsonl").readline())["t0"] if len(sys.argv)<3 else sys.argv[2]
def g(k):
    out=[]; t=time.time()
    while True:
        r=c.logs(k,since=since,offset=len(out),limit=2000)["results"]; out+=r
        if len(r)<1000: return k,out,round(time.time()-t,1)
with ThreadPoolExecutor(3) as ex, open(f"../runs/{run}/clean.jsonl","w",encoding="utf-8") as f:
    for k,o,s in ex.map(g,("sysmon","eventlog","network","firewall","dnsserver","defender","weblogs")):
        print(k,len(o),s,"s")
        for r in o: f.write(json.dumps({"kind":k,**r})+"\n")
