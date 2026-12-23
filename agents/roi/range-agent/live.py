"""Fresh world, start one attack, run agent.py against it, save everything. Usage: live.py runN. Stops the agent after 9 minutes."""
import sys,os,json,time,subprocess,urllib.request
sys.path.insert(0,".."); import env
from starter_kit.client import RangeClient,RangeError
run=sys.argv[1]; d=f"../runs/{run}"; os.makedirs(d,exist_ok=True); c=RangeClient(env.API,token=env.TOKEN)
def spend():
    r=urllib.request.urlopen(urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"]+"/key/info",headers={"x-api-key":os.environ["ANTHROPIC_API_KEY"]}),timeout=20)
    return json.loads(r.read())["info"]["total_spend"]
s=c.score()
if s["ticks"]:
    try: c.scorecard()
    except RangeError: raise SystemExit("an attack is running right now (maybe a teammate's); not touching it")
    for n in range(3):
        t=time.time()
        try: print("reset",json.dumps(c.reset())[:200],flush=True)
        except Exception as x: print("reset answer",repr(x)[:90],flush=True)
        print("  took",round(time.time()-t,1),flush=True); time.sleep(3)
        try:
            if c.score()["ticks"]==0: break
        except Exception as x: print(repr(x)[:90])
for _ in range(20):
    try: s=c.score(); break
    except Exception: time.sleep(2)
print("ticks after reset",s["ticks"],flush=True)
if s["ticks"]: raise SystemExit("reset did not work, not starting")
0; t0=c.logs_latest("sysmon",1)["results"][0]["timestamp"]; s0=spend()
json.dump({"t0":t0,"spend0":s0},open(d+"/meta.jsonl","w"))
json.dump({h["id"]:c.host(h["id"]) for h in c.hosts()[:1]},open(d+"/hosts0.jsonl","w"))
print("start",c.start_attack(),flush=True)
delay=float(sys.argv[2]) if len(sys.argv)>2 else 0; time.sleep(delay); print("agent starts",delay,"s late at",json.dumps({k:c.score()[k] for k in ("ticks","encrypted_hosts")}),flush=True)
e=dict(os.environ,RANGE_API=env.API,TOKEN=env.TOKEN,PYTHONIOENCODING="utf-8")
p=subprocess.Popen([sys.executable,os.environ.get("AGENT","agent.py"),"--api",env.API,"--interval","10"],env=e,stdout=open(d+"/agent.txt","w",encoding="utf-8"),stderr=subprocess.STDOUT)
try: p.wait(540)
except subprocess.TimeoutExpired: p.terminate(); print("agent stopped after 9 minutes")
try: card=c.scorecard(); json.dump(card,open(d+"/card.json","w")); print("CARD",json.dumps(card))
except RangeError as x: print("not over:",x,json.dumps(c.score()))
print("spent",round(spend()-s0,3))
