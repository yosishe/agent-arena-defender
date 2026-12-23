"""Ask the real Haiku about the machines weak.py flags on normal logs. Any chosen option is a wrong action. Usage, from a version's folder: python ../normal_haiku.py"""
import sys,json,glob; sys.path[:0]=["starter_kit/..",".",".."]
import agent, replay
import env                      # after agent: env puts the kit folder, with another agent.py, in front
from concurrent.futures import ThreadPoolExecutor
agent.log=lambda *a:None; q=replay.fresh()
for f in sorted(glob.glob("../baseline/*.json")):
    b=f.replace("\\","/").split("/")[-1][:-5]
    if b=="hosts": continue
    k,ev=b.split("-"); g={"sysmon":q.sysmon,"eventlog":q.security,"network":q.traffic,"weblogs":getattr(q,"web",None)}.get(k)
    for r in json.load(open(f))[replay.OLD.get(ev,0):]:
        if g: g(r)
q.model="claude-haiku-5-5"; texts=[]; real=type(q).ask
q.ask=lambda t: texts.append(t) or {"options":[],"why":""}
flagged=[(k.host,k.strong()) for k,_ in q.options()]; q.decide()
print("flagged (machine, acted on without Haiku):",flagged)
if texts:
    with ThreadPoolExecutor(4) as p: answers=list(p.map(lambda i: real(q,texts[0]),range(8)))
    print("real Haiku, 8 tries, options chosen:",[a and a.get("options") for a in answers]); print("why:",[a and a.get("why") for a in answers][:2])
    print("\n".join(l[:200] for l in texts[0].split("\n") if l.startswith("- "))[:900])
