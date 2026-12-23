import sys,os,json,time,urllib.request
sys.path.insert(0,"..")
import env
from starter_kit.skeleton_agent import _post
from starter_kit.client import RangeClient
for k in ("RANGE_API","TOKEN","ANTHROPIC_BASE_URL","ANTHROPIC_API_KEY"): print(k, "set" if os.environ.get(k) else "MISSING")
key=os.environ["ANTHROPIC_API_KEY"]; b=os.environ["ANTHROPIC_BASE_URL"].rstrip("/")
def info():
    try: s=urllib.request.urlopen(urllib.request.Request(b+"/key/info",headers={"x-api-key":key}),timeout=20).read().decode()
    except Exception as e: s=repr(e)+str(getattr(e,"read",lambda:b"")()[:200])
    print("budget:",s.replace(key,"<key>")[:700])
info()
for i in range(3):
    t=time.time()
    try: r=_post(b+"/v1/messages",{"x-api-key":key,"anthropic-version":"2023-06-01","content-type":"application/json"},{"model":"claude-haiku-5-5","max_tokens":100,"messages":[{"role":"user","content":"Reply with the word ready."}]}); print(round(time.time()-t,1),"s",r["model"],r["content"][-1].get("text"),r["usage"].get("output_tokens"))
    except Exception as e: print("ERR",repr(e),getattr(e,"read",lambda:b"")()[:300])
c=RangeClient(os.environ["RANGE_API"],token=os.environ["TOKEN"])
try: print("card",str(c.scorecard())[:300])
except Exception as e: print("card",str(e)[:200])
s=c.score(); print("ticks",s["ticks"])
for k in ("sysmon","eventlog","network"): print(k,c.logs_latest(k,1)["results"][0]["timestamp"])
