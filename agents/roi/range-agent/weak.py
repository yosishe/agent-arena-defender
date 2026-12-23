"""Normal logs only: how often does each sign show, and which machines would Haiku be asked about?"""
import sys,json,glob,collections; sys.path.insert(0,'.'); sys.path.insert(0,'..')
import agent,replay
agent.log=lambda *a:None; q=replay.fresh(); n=0
for f in sorted(glob.glob("../baseline/*.json")):
    b=f.replace("\\","/").split("/")[-1][:-5]
    if b=="hosts": continue
    k,ev=b.split("-"); rows=json.load(open(f))[replay.OLD.get(ev,0):]
    g={"sysmon":q.sysmon,"eventlog":q.security,"network":q.traffic,"weblogs":q.web}.get(k)
    for r in rows:
        if g: g(r); n+=1
print("normal lines",n,"asked about",[(k.host,sorted(k.signs)) for k,_ in q.options()]); print(collections.Counter(s for k in q.cases.values() for s in k.signs)); print("most signs on one machine",max(len(k.signs) for k in q.cases.values()))
print("backdoors",q.backdoors,"| machines wrongly thought encrypted:",sorted(q.ransom))
