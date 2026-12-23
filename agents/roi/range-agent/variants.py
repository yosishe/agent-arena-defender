"""Would we still notice if the attacker used other tools and names? Replays the recorded attack, changed in one way at a time.
Offline. Prints, per variant, for each taken machine: its signs, if Haiku would be asked, and if there is something to act with.
Usage, from private/v2: python variants.py"""
import json,re,sys; sys.path.insert(0,'.'); sys.path.insert(0,'..')
import agent,replay
agent.log=lambda *a:None
R=sorted((json.loads(l) for l in open("../runs/run1/clean.jsonl",encoding="utf-8")),key=lambda r:r["timestamp"])
FILES=("zoomupdatetask.exe","mpdefendercoreservice.exe","microsoftedgeupdatetask.exe")
MINE={"OPS-WS-990","SRV-FILE01","DC01-7"}
def low(r,k): return str(r.get(k,"")).lower()
def bad(p): return p.split("\\")[-1] in FILES
def swap(f):
    def g(r):
        r=dict(r); return f(r) if r.get("host") in MINE else r
    return g
def rename(path):
    def f(r):
        for k in ("image","parent_image","details","source_image"):
            if bad(low(r,k)): r[k]=path
        return r
    return swap(f)
def outside_as(path):
    def f(r):
        if r.get("event_id")==3 and not agent.inside(r.get("destination_ip")) and agent.base(r.get("image")) not in agent.BROWSERS: r["image"]=path
        return r
    return swap(f)
def parent(old,new):
    def f(r):
        if r.get("event_id")==1 and agent.base(r.get("parent_image")) in old and (bad(low(r,"image")) or "powershell" in low(r,"image")): r["parent_image"]=new
        return r
    return swap(f)
def shell(r):
    for k in ("image","source_image"):
        if low(r,k).endswith("powershell.exe"): r[k]="C:\\Users\\Public\\python.exe"
    return r
def dump(r):
    if low(r,"target_filename").endswith("wer\\temp\\lsass.dmp"): r["target_filename"]="C:\\Users\\Public\\report.bin"
    return r
def drop(test): return lambda r: None if r.get("host") in MINE and test(r) else r
V={"as recorded":lambda r:r,
 "remote control inside a fake chrome.exe":outside_as("C:\\ProgramData\\Google\\chrome.exe"),
 "planted program in C:\\Windows\\Temp":rename("C:\\Windows\\Temp\\svc.exe"),
 "moves by installing a service":parent({"wmiprvse.exe"},"C:\\Windows\\System32\\services.exe"),
 "moves by a remote task":parent({"wmiprvse.exe"},"C:\\Windows\\System32\\svchost.exe"),
 "moves by SSH":parent({"wmiprvse.exe"},"C:\\Windows\\System32\\OpenSSH\\sshd.exe"),
 "entry without an Office program":parent(agent.OFFICE,"C:\\Windows\\explorer.exe"),
 "Python instead of PowerShell":swap(shell),
 "password copy not named .dmp":swap(dump),
 "no startup entries or tasks":drop(lambda r:r.get("event_id") in (13,4698)),
 "no outside connections in the endpoint logs":drop(lambda r:r.get("event_id")==3 and not agent.inside(r.get("destination_ip")))}
if __name__=="__main__":
    for name,f in V.items():
        d=replay.fresh(); d.ransom=set()
        for r in R:
            if "2026-12-20T05:50"<r["timestamp"]: break
            r=f(r)
            if r is None: continue
            {"sysmon":d.sysmon,"eventlog":d.security}.get(r["kind"],lambda r:None)(r)
        opts={k.host:[a for a,_,_ in o] for k,o in d.options()}
        print("##",name)
        for h in ("WKS10","SRV-FILE","DC01"):
            k=d.cases.get(h); print("   %-8s %-6s %-28s %s"%(h,"STRONG" if k and k.strong() else "weak",",".join(sorted(set(opts.get(h,["NOTHING TO DO"])))),sorted(k.signs) if k else []))
        extra=[h for h in opts if h not in("WKS10","SRV-FILE","DC01")]
        if extra: print("   innocent machines asked about:",extra)
