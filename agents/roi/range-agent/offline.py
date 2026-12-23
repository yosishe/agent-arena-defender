"""No range, no model: does agent.py survive failures and stay inside the rules?"""
import sys,os,json,ast; sys.path.insert(0,'.'); sys.path.insert(0,'..')
src=open("agent.py",encoding="utf-8").read(); ast.parse(src,feature_version=(3,9)); print("3.9 syntax ok, bytes",len(src))
os.environ["ANTHROPIC_BASE_URL"]="http://127.0.0.1:9"; os.environ["ANTHROPIC_API_KEY"]="x"
import agent,replay
rows=[json.loads(l) for l in open("../runs/run1/clean.jsonl",encoding="utf-8")]
def feed(cut):
    d=replay.fresh()
    for r in sorted(rows,key=lambda r:r["timestamp"]):
        if r["timestamp"]<cut: (d.sysmon if r["kind"]=="sysmon" else d.security if r["kind"]=="eventlog" else (lambda x:0))(r)
    d.learned=True; return d
d=feed("2026-12-20T07:51"); d.decide(); print("Haiku down ->",sorted(d.done))
d=feed("2026-12-20T07:51"); d.ask=lambda t:{"options":[1,99,"x",-3],"why":"odd answer"}; d.decide(); print("odd answer ->",sorted(d.done))
d=feed("2026-12-20T07:51"); d.ask=lambda t:{"options":[],"why":"no"}; d.decide(); print("says no ->",sorted(d.done))
d=feed("2026-12-20T07:51"); T=[]; d.ask=lambda t:T.append(t); d.decide(); print("prompt chars",len(T[0])); print(T[0][:1800])
d=feed("2027"); d.ask=lambda t:None; d.save_what_is_left(); a=sorted(d.done); print("ransomware everywhere ->",len(a),"DC isolated:",("isolate","DC01") in a)
d=feed("2026-12-20T07:53"); d.ask=lambda t:None; d.save_what_is_left(); a=sorted(d.done); print("ransomware just begun, encrypted",sorted(d.ransom),"-> saves",len(a),"DC isolated:",("isolate","DC01") in a)
