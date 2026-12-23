"""Prints recorded lines whose shape never appeared in the saved normal samples."""
import json,re,sys,glob,collections as C
run=sys.argv[1]; B=set()
def shape(r):
    k=r.get("log") or r["source"]; e=r.get("event_id")
    if e in(1,4688): 
        cl=r.get("command_line",""); return (k,e,(r.get("parent_image") or r.get("parent_process_name","")).lower(),(r.get("image") or r.get("new_process_name","")).lower(),re.sub(r"\\\\\S+|\d+","#",cl)[:60])
    if e==3: return (k,e,r["image"].lower(),str(r["destination_port"]))
    if e==10: return (k,e,r["source_image"].lower(),r["granted_access"])
    if e==11: return (k,e,r["image"].lower(),re.sub(r"\d+","#",re.sub(r"Users\\[^\\]+","Users",r["target_filename"]))[:60])
    if e==22: return (k,e,r["image"].lower())
    if e in(7045,): return (k,e,r["service_name"],r["image_path"].lower())
    if e==4698: return (k,e,r["task_name"],r["command"].lower())
    if e in(4624,4625): return (k,e,r["logon_type"],r["logon_process"])
    if e==4769: return (k,e,r["service_name"].split("/")[0],r["ticket_encryption"])
    if e: return (k,e)
    if k=="conn": return (k,str(r.get("id.resp_p")),r.get("service"))
    if k=="weblog": return (k,r["path"],r["method"])
    return (k,)
for f in glob.glob("baseline/*-*.json"):
    for r in json.load(open(f)): B.add(shape(r))
if __name__=="__main__":
    lo=int(sys.argv[2]) if len(sys.argv)>2 else -1; g=C.OrderedDict()
    for l in open(f"runs/{run}/logs.jsonl",encoding="utf-8"):
        try: r=json.loads(l)
        except ValueError: continue
        if r["tick"]<lo or shape(r) in B: continue
        key=(shape(r),r["host"]); g.setdefault(key,[]).append(r)
    for (s,h),v in sorted(g.items(),key=lambda x:x[1][0]["timestamp"]):
        r={k:x for k,x in v[0].items() if k not in("source","channel","_id","at","kind","uid","hashes","host","timestamp","source_port")}
        print(v[0]["timestamp"][8:19],h,"x%d"%len(v),json.dumps(r).replace("C:\\\\Windows\\\\System32\\\\","S32\\\\")[:430])
