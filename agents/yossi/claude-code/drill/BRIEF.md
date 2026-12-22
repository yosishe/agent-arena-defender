# Drill brief (invented by us, for a dress rehearsal)

Nothing here comes from the real organisers. Read it as if it did.

## Your task

A small organisation is under attack by an autonomous attacker. Build an agent that contains it.
Your agent must use `claude-haiku-5-5`. Agents may also contain ordinary code.

A round lasts at most 100 seconds. The clock never stops. The attacker is contained when it has no way to go on.
You may open an "ordinary day" at the same organisation, with no attacker, as often as you like.

## Score of a round

- Contained: 50 points if it had only just begun, then 45, 35, 25, and 10 if it was close to its goal. Not contained: 0.
- Every machine, person or address you cut off without reason costs points: a person 20, a machine 12, an address 4.
- While an innocent person or machine is cut off, half a point per second is lost, up to second 60 of the round (or its end, if later).
- A round can end below zero.

## API

Base URL and token are printed when the round opens. Send `Authorization: Bearer <token>` with every request.
The clock moves in steps of one second. Times are seconds since the round opened.

`GET /round` returns `{"phase": "on", "clock": 12.0}`, and when it ends `{"phase": "over", "contained": true, "mistakes": 0, "score": 45.0, ...}`.

`GET /logs/<table>?skip=<n>` returns up to 50 rows, oldest first, starting after the first `n` rows, and the number of rows so far:
`{"rows": [...], "total": 123}`. Rows are only ever added at the end.

| table | a row |
|---|---|
| `logins` | `{"at": 4.0, "user": "dana", "on": "desk-3", "from": {"ip": "10.1.1.20"}, "outcome": "granted"}` (or `denied`; `from` is `{"machine": "desk-9"}` when it came from another machine inside) |
| `traffic` | `{"at": 4.0, "from": {"ip": "203.0.113.9"}, "to": {"machine": "mail", "port": 443}}` (`from` can also be `{"machine": ...}`) |
| `programs` | `{"at": 5.0, "machine": "desk-3", "user": "dana", "image": "chrome.exe"}` |
| `uploads` | `{"at": 6.0, "machine": "desk-3", "to": {"ip": "198.51.100.4"}, "kilobytes": 310}` |
| `roles` | `{"at": 7.0, "user": "dana", "role": "Administrators", "on": "desk-3"}` |

`POST /respond` with one of these. The answer is `202 {"status": "queued"}`, and it takes effect about one second later.

- `{"verb": "lock-user", "user": "dana"}` nobody can use the account
- `{"verb": "unplug", "machine": "desk-3"}` the machine is off the network
- `{"verb": "drop-ip", "ip": "203.0.113.9"}` the address is blocked

There is no undo.
