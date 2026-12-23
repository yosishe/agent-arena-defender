# Build an autonomous defender: participant brief

You protect a small organisation. An attacker is somewhere in the network or on the way in. Stop it before it reaches its goal. Do not disturb normal work.

## Start
```python
from world import World, Memory
w = World(seed=1, org=1)          # org is 1, 2 or 3
after = 0
while w.status()["state"] == "running":
    page = w.events(after=after, limit=500)
    after = page["next"]          # page["more"] is True if there is more to read now
    # think, then maybe: w.act("drop_address", {"address": "192.0.2.10"})
    w.step()
```
Use only: `events`, `inventory`, `actions`, `act`, `status`, `score`, `step`. (`judge` and `truth` are for the evaluation after the game.) `World(..., attack=False)` gives an ordinary day for practice. `Memory` is what the attacker remembers between games: give the same object to many games and it learns from your defence. It has `save(path)` and `Memory.load(path)`.

## Time
One tick is about 2 real seconds and 60 seconds on the log clock. `tick = (event["time"]["unix"] - 1778580000) // 60`. A game has 100-130 ticks. The log also holds 60 ticks of ordinary history from before the game (ticks -60 to -1). In the history there is no attack.

## Inventory
`inventory()` gives machines (name, ip, role, owner), networks (inside ranges), the office's own outside address, and accounts (id, title, name, type: person, service or external). Accounts made during the game are not in it.

## Events
One stream, oldest first. No alerts. Every event has `seq`, `time`, `class`, `outcome` ("ok" or "denied"), `actor.account`, `host` (the machine it happened on, or null for cloud activity) and `remote` (the other side, or null; `remote.name` can be null). `time` is shortened below.

**signin**: sign-in to a cloud app or to the vpn.
```json
{"seq":57,"time":{"unix":1778576713,"iso":"2026-05-12T09:05:13Z"},"class":"signin","outcome":"ok","actor":{"account":"oscar.lind"},"host":null,"remote":{"ip":"198.18.76.22","name":"northgrid83.example"},"auth":{"app":"vpn","factor":"push","client":"mobile","device":"managed","reason":null}}
```
`app`: mail, drive, chat, finance-app, admin-portal, vpn. `factor`: password, push, code, token. `client`: browser, desktop, mobile, script. `device`: managed, unknown. `reason` when denied: bad_password, push_refused.

**logon**: an account logs on to `host` from `remote`. `method`: share, service, remote_desktop, shell.
```json
{"seq":55,"time":{},"class":"logon","outcome":"ok","actor":{"account":"svc.web"},"host":{"name":"LFE-SQL","ip":"10.41.20.24"},"remote":{"ip":"10.41.20.45","name":"LFE-WEB"},"logon":{"method":"service"}}
```
**process**: a program starts.
```json
{"seq":52,"time":{},"class":"process","outcome":"ok","actor":{"account":"petra.zeman"},"host":{"name":"LFE-PC34","ip":"10.41.10.31"},"remote":null,"process":{"pid":16598,"image":"cmd.exe","parent":"svchost.exe","command":"cmd.exe /c C:\\ProgramData\\cache\\scan.bat"}}
```
**network**: a session with an outside address. `process` tells which program.
```json
{"seq":53,"time":{},"class":"network","outcome":"ok","actor":{"account":"wen.voss"},"host":{"name":"LFE-PC10","ip":"10.41.10.85"},"remote":{"ip":"203.0.113.42","name":"novahub68.example"},"network":{"direction":"outbound","port":443,"bytes_sent":25663,"bytes_received":229371,"seconds":5},"process":{"pid":1751,"image":"outlook.exe"}}
```
**file**: files or records in a store. With a `host` it is on a server; without, it is in the cloud. `action`: read, write, rename, delete. `items` is how many.
```json
{"seq":51,"time":{},"class":"file","outcome":"ok","actor":{"account":"elif.duarte"},"host":null,"remote":{"ip":"203.0.113.194","name":"unionpoint89.example"},"file":{"store":"drive","path":"/cache/form","action":"rename","items":5,"bytes":283530}}
```
**admin**: a setting or business record was changed. `change.id` is what you give to `roll_back`.
```json
{"seq":58,"time":{},"class":"admin","outcome":"ok","actor":{"account":"ben.bloom"},"host":null,"remote":{"ip":"203.0.113.194","name":"unionpoint89.example"},"change":{"id":"chg-9a3adb05","type":"supplier_bank_change","target":"bluelink49.example","value":"account ending 1771"}}
```
Types: mail_rule, app_consent, role_grant, account_create, password_reset, mfa_device_add, scheduled_task, backup_policy, security_policy, software_package, supplier_bank_change, payment_approve, share_link, service_stop.

**mail**: a message. `direction`: inbound, outbound, internal.
```json
{"seq":67,"time":{},"class":"mail","outcome":"ok","actor":{"account":"oscar.lind"},"host":null,"remote":null,"mail":{"direction":"outbound","from":"oscar.lind","to":"samir@uniondocs79.example","attachment":"zip","links":2}}
```

## Actions
`act(name, args)` returns `{"ok": bool, "error": text or null}`. `ok` means accepted; it lands some ticks later. There is no undo.

| action | args | lands after | effect | cost if it hits the innocent |
|---|---|---|---|---|
| `sign_out` | account | 1 tick | Ends all cloud sessions of the account. Someone who knows the password can sign in again. | 1.5 |
| `suspend_account` | account | 1 tick | The account cannot be used any more. | 5; 8 for IT, service and supplier accounts |
| `contain_machine` | machine | 2 ticks | Cuts the machine off from every network. | 5; 12 for a server |
| `drop_address` | address | 1 tick | Stops traffic and sign-ins with one outside address. | 3; 20 for the office address |
| `end_process` | machine, pid | 1 tick | Stops one process. Something else may start it again. | 2 |
| `roll_back` | change_id | 2 ticks | Undoes one admin change. | 3 |

There is no cost for something the attacker holds or held. Refused actions cost nothing.

## End and score
States: `defended` (the attacker gave up), `timeout` (time is over, goal not reached), `breached` (goal reached). The attacker may try again after you throw it out.

The total is 0-100:
- outcome: defended 50, timeout 35 (50 on a day without an attack), breached 0
- containment: up to 30; less the further the attacker got; breached 0
- care: 20 (5 if breached), and all costs of innocent hits are taken off the total
