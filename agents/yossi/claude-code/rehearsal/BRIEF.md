# Defend the network: participant brief

You defend the network of a small organisation. An attacker wants to reach a goal. Your agent reads the logs, decides, and acts. It works alone while the game runs.

Please do not open the `.py` files or `ORGANISER.md` in this folder before your rounds. They contain the answers.

## The game

- The clock starts at your first authenticated request. One tick takes 2 real seconds and stands for one minute in the logs.
- A game lasts at most 150 ticks. It ends earlier if the attacker reaches the goal, or has no way left in.
- When the game starts, the log store already holds 40 minutes of ordinary activity.
- The organisation stays the same between rounds. The day, the work people do and the attack change.
- The attacker learns between rounds. It also reacts during a round.
- Some rounds may have no attacker at all.
- It is a working day. People make mistakes, travel, install programs and move files.

## API

Base address: `http://127.0.0.1:8099`. Send `Authorization: Bearer <token>` with every request. All answers are JSON.

| Request | Answer |
| --- | --- |
| `GET /logs?after=<cursor>&limit=200&feed=<feed>` | `{"events": [...], "next": "<cursor>", "more": true}`. `after`, `limit` (1 to 500) and `feed` are optional. Without `after` you start at the oldest event. Pass `next` as the next `after`. |
| `GET /inventory` | Networks, machines (name, ip, role, owner, critical) and accounts. A laptop has `ip: null`, because it gets an address from the VPN pool per session. |
| `GET /status` | `{"state": "running", "tick": 12, "max_ticks": 150, "clock": "..."}`. State is `running`, `defended`, `breached` or `timeout`. |
| `GET /actions` | The action list, what you have in place now, and your past actions. |
| `POST /actions` | Send `{"action": "...", "args": {...}}`. Answer: `{"ok": true, "ticket": "ACT-001", "lands_at_tick": 13}` or `{"ok": false, "error": "..."}`. |
| `GET /score` | Your score, after the game ends (409 before that). |
| `GET /report` | Score and the true story of the attack, after the game ends (409 before that). |

## Logs

Every event has `id`, `@timestamp`, `feed`, `sensor`, and either `body` (structured) or `raw` (one text line). Some feeds arrive up to one tick late, so timestamps are not always in order. Some feeds name a machine by IP address, others by name.

**`edge-fw`**: traffic between the network and the internet.
```json
{"id":"evt-000003","@timestamp":"2026-08-05T11:33:04.847Z","feed":"edge-fw","sensor":"edge-01","body":{"verdict":"allow","rule":"egress-default","proto":"tcp","src":{"ip":"10.41.10.17","port":51593},"dst":{"ip":"198.51.100.182","port":443},"bytes":{"sent":1623,"received":2902},"duration_s":9.1}}
```
**`dns`**: names that machines look up. Machines remember answers, so not every connection has a lookup.
```json
{"id":"evt-000012","@timestamp":"2026-08-05T11:33:22.406Z","feed":"dns","sensor":"resolver","body":{"client":"10.41.20.54","qname":"files.unionmaps.example.net","qtype":"A","rcode":"NOERROR","answers":["198.18.237.188"]}}
```
**`netflow`**: traffic between internal machines.
```json
{"id":"evt-000008","@timestamp":"2026-08-05T11:33:20.217Z","feed":"netflow","sensor":"core-sw","body":{"src":"10.41.10.17","dst":"10.41.10.20","dport":1433,"proto":6,"octets":44904,"packets":549}}
```
**`identity`**: sign-ins to cloud services, the VPN and the supplier portal. `outcome` is `success`, `bad_password`, `unknown_user`, `mfa_failed` or `account_disabled`.
```json
{"id":"evt-000002","@timestamp":"2026-08-05T11:33:01.321Z","feed":"identity","sensor":"sso","body":{"type":"signin","principal":"vera.rosen@harrowpike.example","app":"Mail","outcome":"success","client":{"ip":"10.41.20.1","agent":"Mozilla/5.0 (Windows NT 10.0; rv:133.0) Firefox/133.0"},"mfa":"remembered"}}
```
**`vpn`**: VPN gateway, raw text: `tunnel-up` and `session-stats` lines.
```json
{"id":"evt-000038","@timestamp":"2026-08-05T11:35:08.836Z","feed":"vpn","sensor":"hps-vpn01","raw":"<134>sslvpnd[2214]: tunnel-up user=ines.coyle peer=203.0.113.186 assigned=10.41.250.37 client=AnyLink/5.0"}
```
**`windows`**: Windows security log. Event IDs: 4624 logon, 4625 failed logon, 4672 logon with administrator rights, 4769 service ticket request. Logon type 2 is at the machine, 3 is over the network, 10 is remote desktop.
```json
{"id":"evt-000001","@timestamp":"2026-08-05T11:33:01.265Z","feed":"windows","sensor":"wef-collector","body":{"EventID":4624,"Computer":"hps-ws03.harrowpike.example","Channel":"Security","EventData":{"TargetUserName":"vera.rosen","IpAddress":"127.0.0.1","LogonType":2,"AuthenticationPackageName":"Kerberos"}}}
```
**`edr`**: endpoint agent. `event` is `process_start`, `process_access`, `service_install` or `file_create`.
```json
{"id":"evt-000055","@timestamp":"2026-08-05T11:35:26.519Z","feed":"edr","sensor":"edr-cloud","body":{"event":"process_start","device":"HPS-WS18","user":"HARROWPIKE\\wim.dunmore","process":{"pid":1864,"path":"C:\\Program Files\\Chrome\\chrome.exe","cmdline":"\"C:\\Program Files\\Chrome\\chrome.exe\"","sha1_16":"7a73b78f679a6fd6"},"parent":"explorer.exe"}}
```
**`file-audit`**: file server. `op` is `read`, `write` or `rename`.
```json
{"id":"evt-000078","@timestamp":"2026-08-05T11:38:21.280Z","feed":"file-audit","sensor":"hps-fs01","body":{"op":"read","client":"10.41.250.106","account":"paloma.kestrel","path":"\\\\hps-fs01\\drawings\\1828-Quiet Post","files":5,"bytes":1745771}}
```
**`app-audit`**: the business application. `action` is `view`, `query`, `update`, `export`, `bank_detail_change` or `payment_approve`.
```json
{"id":"evt-000071","@timestamp":"2026-08-05T11:37:39.105Z","feed":"app-audit","sensor":"Plumbline","body":{"actor":"greta.pryce","from":"10.41.20.79","action":"view","object":"customers","rows":7}}
```
**`mail`**: mail system. `op` is `deliver`, `items_accessed` or `rule_create`.
```json
{"id":"evt-000021","@timestamp":"2026-08-05T11:33:39.278Z","feed":"mail","sensor":"mail-gw","body":{"op":"deliver","sender":"piotr.joyce@harrowpike.example","to":["goran.iveson@harrowpike.example"],"subject":"Delivery schedule change","links":[],"attachments":[],"verdict":"clean","message_id":"6fb9c4de2f@mx"}}
```
**`web`**: public web server, raw access log.
```json
{"id":"evt-000017","@timestamp":"2026-08-05T11:33:25.263Z","feed":"web","sensor":"hps-www01","raw":"198.51.100.104 - - [05/Aug/2026:11:33:24 +0000] \"GET /news HTTP/1.1\" 200 4433 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0\""}
```
**`ops`**: backup and software deployment, raw text.
```json
{"id":"evt-000159","@timestamp":"2026-08-05T11:42:48.662Z","feed":"ops","sensor":"backup","raw":"level=info job=incr-database state=started target=hps-plumb-db by=svc-backup"}
```

## Actions

A machine can be given by name or current IP. An account is given by its id.

| Action | Arguments | Effect | Lands after |
| --- | --- | --- | --- |
| `block_address` | `address` | The firewall and the resolver refuse this outside IPv4 address or domain, both ways. | 1 tick |
| `isolate_host` | `host` | The machine loses all network contact. Its logs stop too. | 1 tick |
| `suspend_account` | `account` | Ends all sessions and refuses new ones. The owner cannot work. | 1 tick |
| `rotate_credentials` | `account` | Ends sessions and sets new credentials. The rightful owner continues with the new ones. | 2 ticks |
| `kill_process` | `host`, `pid` | Stops one process. Whatever started it stays on the machine. | 1 tick |
| `hold_data` | `server` | Freezes the data on a file, app, database or backup server for 15 ticks: no bulk reading, changing or deleting. It buys time and removes nobody. Then it is unavailable on that server for 20 ticks. | 1 tick |
| `release` | `kind` (`address`, `host`, `account`, `data`), `target` | Undoes one of your actions. | 1 tick |

## Score, 0 to 100

| Part | Points |
| --- | --- |
| Containment | 55 if the attacker is thrown out (`defended`), 30 if time runs out before it reaches the goal, 0 if breached |
| Earliness | up to 25: the less of its plan the attacker completed, the more you get; 0 if breached |
| Precision | 20 × the share of your landed actions that hit something the attacker controls or uses; half of that if breached; 0 if you never act during an attack |
| Wrong actions | minus points for each action that hits the innocent |
| Business impact | minus points for disruption, also when the action was right |

| Action | If it was wrong | Always |
| --- | --- | --- |
| `block_address` | 3 for a business service, 1 for another site, 0.3 for background noise | 0 |
| `isolate_host` | 4 workstation or laptop, 7 server, 12 critical server | 0.5 / 1 / 4 |
| `suspend_account` | 3.5 person, 8 service account | 0.5 / 2 |
| `rotate_credentials` | 1.5 person, 3.5 service account | 0.2 / 1 |
| `kill_process` | 1.5, or 4 on a server | 0 |
| `hold_data` | 4 | 1.5 |

A wrong block, isolation or suspension also costs a little on every tick (0.03 to 0.3) until you release it. `release` is free and does not count for precision.

On a day with no attacker the state at the end is `timeout`. You start from 100, lose the 20 precision points if you act at all, and pay the costs above.

## Start the arena

```sh
ARENA_TOKEN=choose-one python3 server.py --port 8099 --seed 1 --org 1 --memory attacker-memory.json
```
`--org` is 1 to 4. `--ordinary` runs a day with no attacker. `--tick-seconds` changes the speed. Restart the server for a new game. Keep the memory file between rounds, and do not read it.
