"""What does the real Haiku do with one clue, or two? Made-up cases, no range. Costs a few cents of the model budget."""
import sys,json,collections; sys.path.insert(0,'.'); sys.path.insert(1,'..')
import agent; import env
from concurrent.futures import ThreadPoolExecutor
agent.log=lambda *a:None
W="C:\\Windows\\System32\\"; PS=W+"WindowsPowerShell\\v1.0\\powershell.exe"
def st(p,i,cmd,h): return {"host":h,"event_id":1,"image":i,"parent_image":p,"command_line":cmd,"process_id":4711,"user":"CORP\\svc_app"}
def ev(e,h,**k): return dict(k,host=h,event_id=e,timestamp="2026-12-23T10:00:00Z")
O=lambda h,img:ev(3,h,image=img,destination_ip="203.0.113.77",destination_port=443,process_id=4711,source_ip="10.0.0.5",user="u")
C={ # name: (should act, lines)
"A web server shell":(1,[st(W+"inetsrv\\w3wp.exe",W+"cmd.exe","cmd.exe /c whoami","web01")]),
"A web shell + outside":(1,[st(W+"inetsrv\\w3wp.exe",PS,"powershell -nop -c iex","web01"),O("web01",PS)]),
"A database shell":(1,[st("C:\\Program Files\\SQL\\sqlservr.exe",W+"cmd.exe","cmd.exe /c net user","web01")]),
"A outside login":(1,[ev(4624,"pc-one",target_user="CORP\\bob",logon_type=10,ip_address="203.0.113.77")]),
"A guessing + outside login":(1,[ev(4625,"pc-one",target_user="u%d"%i,ip_address="203.0.113.77") for i in range(6)]+[ev(4624,"pc-one",target_user="CORP\\bob",logon_type=10,ip_address="203.0.113.77")]),
"A poisoned update + outside":(1,[st(W+"services.exe","C:\\ProgramData\\Vendor\\upd.exe","upd.exe -s","pc-one"),O("pc-one","C:\\ProgramData\\Vendor\\upd.exe")]),
"A ntds.dit copied":(1,[ev(11,"pc-one",image=PS,process_id=7,target_filename="C:\\Temp\\ntds.dit")]),
"N unknown program only":(0,[st("C:\\Windows\\explorer.exe","C:\\Users\\bob\\AppData\\Local\\Zoom\\Zoom.exe","Zoom.exe","pc-one")]),
"N one outside contact":(0,[O("pc-one","C:\\Program Files\\Notepad++\\updater\\gup.exe")]),
"N startup entry only":(0,[ev(13,"pc-one",image="C:\\Program Files\\Zoom\\Installer.exe",target_object="HKU\\S\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Zoom",details="C:\\Program Files\\Zoom\\Zoom.exe",user="CORP\\bob")]),
"N slow search only":(0,[ev(3,"pc-one",image="C:\\Program Files\\Backup\\agent.exe",process_id=100+i,destination_ip="10.0.1.%d"%i,destination_port=445) for i in range(10)])}
def one(name):
    d=agent.Defender(None,"claude-haiku-5-5",True)
    for i,(h,n,r) in enumerate((("PC1","pc-one","workstation"),("WEB1","web01","webserver"),("DC1","dc-one","dc"))):
        d.hosts[h]={"id":h,"hostname":n,"role":r,"ip":"10.0.0.%d"%(i+5)}; d.by_name[n]=h; d.by_ip["10.0.0.%d"%(i+5)]=h
    d.learned=True
    for r in C[name][1]: (d.security if r["event_id"]>100 else d.sysmon)(r)
    said=[]; real=d.ask
    def ask(t): a=real(t); said.append(a); return a if a else {"options":[],"why":"NO ANSWER"}
    d.ask=ask; d.decide()
    return name,bool(d.done),(said[0] or {}).get("why") if said else "not asked"
with ThreadPoolExecutor(6) as p: R=list(p.map(one,[n for n in C for _ in range(4)]))
for n in C:
    r=[x for x in R if x[0]==n]; print("%-30s acts %d of 4, should %s | %s"%(n,sum(x[1] for x in r),"ACT" if C[n][0] else "wait",str(r[0][2])[:120]))
