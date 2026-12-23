"""Things people and programs do. Ordinary activity and the attacker both use these same functions,
so nothing in the shape of an event tells who caused it."""
from org import W1, W2, tool

SUBJECTS = ("Updated drawings for review", "Invoice {n}", "Meeting notes", "Your weekly digest", "Delivery schedule change",
            "Contract draft v{n}", "Question about order {n}", "Reminder: timesheets", "New price list", "Shared document: plan {n}",
            "Action needed: renew your subscription", "Scan from office printer", "Change of bank details", "Payment run {n}", "Holiday cover")
BAD_PATHS = ("/.env", "/wp-login.php", "/admin/", "/api/v1/users?id=1%27", "/cgi-bin/status", "/server-status", "/backup.zip",
             "/login.aspx", "/upload.aspx", "/api/import", "/phpinfo.php", "/remote/login")
GOOD_PATHS = ("/", "/contact", "/services", "/news", "/assets/site.css", "/assets/app.js", "/careers", "/login.aspx", "/api/quote",
              "/api/import", "/upload.aspx", "/robots.txt", "/favicon.ico")
PARENTS = ("explorer.exe", "WINWORD.EXE", "OUTLOOK.EXE", "chrome.exe", "msiexec.exe", "services.exe", "powershell.exe")
ADMIN_CMDS = (("net.exe", "net group \"Domain Admins\" /domain"), ("whoami.exe", "whoami /all"), ("nltest.exe", "nltest /dclist:"),
              ("ipconfig.exe", "ipconfig /all"), ("quser.exe", "quser"), ("net.exe", "net view /domain"), ("systeminfo.exe", "systeminfo"),
              ("powershell.exe", "powershell -File C:\\Scripts\\inventory.ps1"))


class Acts:
    def __init__(s, w):
        s.w = w
        s.o = w.org

    @property
    def r(s):
        return s.w.r

    # -- small vocabulary
    def folder(s, share=None):
        r = s.r
        sh = share or r.choice(s.o.o["shares"])
        return f"\\\\{s.o.srv['files']}\\{sh}\\{r.randint(1800, 2690)}-{r.choice(W1).title()} {r.choice(W2).title()}"

    def app_path(s, name, acct):
        return s.r.choice((f"C:\\Users\\{acct}\\AppData\\Local\\{name}\\{name}.exe", f"C:\\ProgramData\\{name}\\{name}.exe",
                           f"C:\\Program Files\\{name}\\{name}.exe", f"C:\\Users\\{acct}\\Downloads\\{name}.exe"))

    # -- endpoint
    def run(s, host, acct, name=None, parent=None):
        """An application that is not part of the standard set starts."""
        name = name or tool(s.r)
        p = s.app_path(name, acct)
        cmd = s.r.choice((f'"{p}"', f'"{p}" --background', f'"{p}" /silent', f'"{p}" -c {name.lower()}.cfg'))
        return s.w.start(host, acct, p, cmd, parent or s.r.choice(PARENTS)), name, p

    def admin_cmd(s, host, acct, parent=None):
        img, cmd = s.r.choice(ADMIN_CMDS)
        return s.w.start(host, acct, "C:\\Windows\\System32\\" + img, cmd, parent or s.r.choice(("cmd.exe", "powershell.exe", "services.exe")))

    def install(s, host, acct, name, path):
        s.w.edr(host, "service_install", acct, {"pid": s.r.randint(500, 900), "path": "C:\\Windows\\System32\\services.exe"},
                service={"name": name, "binary": path, "start": s.r.choice(("auto", "auto", "delayed-auto"))})

    def memory_read(s, host, acct, path, pid):
        s.w.edr(host, "process_access", acct, {"pid": pid, "path": path}, target={"image": "lsass.exe", "access": s.r.choice(("0x1010", "0x1410", "0x1000"))})

    def archive(s, host, acct, size):
        nm = f"{s.r.choice(W1)}_{s.r.randint(1, 99)}"
        d = s.r.choice(("C:\\Temp", "D:\\Work", f"C:\\Users\\{acct}\\Documents", "C:\\ProgramData"))
        ext = s.r.choice(("7z", "zip"))
        pid = s.w.start(host, acct, "C:\\Program Files\\7-Zip\\7z.exe", f"7z a {d}\\{nm}.{ext} {d}\\{nm}", s.r.choice(("explorer.exe", "cmd.exe", "powershell.exe")))
        s.w.edr(host, "file_create", acct, {"pid": pid, "path": "C:\\Program Files\\7-Zip\\7z.exe"}, file={"path": f"{d}\\{nm}.{ext}", "bytes": int(size)})
        return pid

    # -- movement in the network
    def logon(s, server, acct, src_ip, src_host=None, ltype=3, ok=True, admin=False, port=None):
        w = s.w
        if src_host:
            w.lan(src_host, server, port or (3389 if ltype == 10 else s.r.choice((445, 5985, 445))))
        elif src_ip and src_ip != "-":
            w.lan_ip(src_ip, server, port or (3389 if ltype == 10 else s.r.choice((445, 5985, 445))))
        if not ok:
            w.win(4625, server, acct, src_ip, ltype, Status="0xC000006D")
            return
        w.win(4624, server, acct, src_ip, ltype, AuthenticationPackageName=s.r.choice(("Kerberos", "Kerberos", "NTLM")))
        if admin:
            w.win(4672, server, acct)

    def tickets(s, acct, src_ip, names):
        for n in names:
            s.w.win(4769, s.o.srv["directory"], acct, src_ip, ServiceName=n, TicketEncryptionType=s.r.choice(("0x12", "0x12", "0x17")))

    def touch(s, src_ip, hosts, ports=None):
        for h in hosts:
            if s.w.ip.get(h) and s.w.ip[h] != src_ip:
                s.w.lan_ip(src_ip, h, s.r.choice(ports or (445, 389, 3389, 135, 1433, 5985, 80)), s.r.randint(180, 4000))

    # -- data
    def read_files(s, client_ip, acct, n, share=None, host=None):
        s.w.share(client_ip, acct, "read", s.folder(share), n, n * s.r.lognormvariate(13.4, .7), host)

    def export(s, acct, client_ip, rows):
        s.w.erp(acct, client_ip, "export", s.r.choice(("customers", "orders", "documents", "contacts", "ledger")), rows)

    def upload(s, host, dst, mb, acct=None):
        return s.w.out(host, dst, mb * 1e6 * s.r.uniform(.85, 1.15), s.r.randint(4000, 90000), acct=acct)

    def beacon(s, host, dst, size=900):
        return s.w.out(host, dst, size * s.r.uniform(.7, 1.5), size * s.r.uniform(.5, 2.2))

    def rename(s, client_ip, acct, n, share=None, host=None):
        s.w.share(client_ip, acct, "rename", s.folder(share), n, 0, host)

    # -- people
    def tunnel(s, acct, ip, pool):
        s.w.vpn(f"tunnel-up user={acct} peer={ip} assigned={pool} client=AnyLink/5.{s.r.randint(0, 3)}", acct)

    def tunnel_stats(s, acct, ip, pool, mb_in, mb_out):
        s.w.vpn(f"session-stats user={acct} peer={ip} assigned={pool} to_client_mb={mb_in:.1f} from_client_mb={mb_out:.1f}", acct)

    def letter(s, sender, to, subject=None, links=(), attachments=(), verdict="clean"):
        s.w.mail("deliver", sender=sender, to=[f"{t}@{s.o.o['dom']}" for t in to],
                 subject=(subject or s.r.choice(SUBJECTS)).format(n=s.r.randint(100, 9900)), links=list(links), attachments=list(attachments),
                 verdict=verdict, message_id=f"{s.r.getrandbits(40):010x}@mx")

    def rule(s, acct, ip):
        s.w.mail("rule_create", mailbox=f"{acct}@{s.o.o['dom']}", client_ip=ip,
                 rule=s.r.choice(("move to Archive if subject contains 'invoice'", "move to RSS Feeds if from accounts", "forward to self if urgent",
                                  "move to Archive if from newsletters", "mark as read if subject contains 'payment'", "delete if from noreply")))

    def mailbox(s, acct, ip, n):
        s.w.mail("items_accessed", mailbox=f"{acct}@{s.o.o['dom']}", client_ip=ip, count=int(n))
