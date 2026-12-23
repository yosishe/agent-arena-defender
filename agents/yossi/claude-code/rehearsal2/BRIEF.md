# Rehearsal arena 2: participant brief

You defend the network of a small organisation. An AI attacker may be trying to reach a goal inside it.
Find it in the logs and stop it. Do not break normal work. Everything here is simulated.

## The game

- One game lasts at most 110 ticks. One tick is about 2 real seconds.
- There are 3 organisations (`org=1`, `2` or `3`). Each keeps its machines, people and habits from game to game.
- Some games are ordinary days with no attacker.
- The attacker remembers earlier games and changes what it does.

```python
from world import World
w = World(seed=1, org=2)
while w.status()["state"] == "running":
    # query, think, act
    w.step()
print(w.score())
```

`status()` gives `{"state", "tick", "max_ticks"}`. States: `running`, `defended` (the attacker gave up),
`breached` (it reached its goal), `timeout` (time ended first; this is also how an ordinary day ends).

## Reading the logs

`query(table, since=0, where=None, limit=100, offset=0)` gives `{"rows": [...], "total": n}`.

- `since` is the first tick to include. `where` is a dict of exact values, for example `{"who": "kira", "ok": 0}`.
- `total` counts all matching rows. One call returns at most 200 rows. Use `offset` for the next page.
- Rows are only added at the end, so paging never skips a row.
- Each world starts with 60 ticks of ordinary history. Ask for `since=-60` to see it. Rows with `t` of 0 or less are history.
- A wrong table or column gives no rows and an `error` text.

| Table | Content | Example |
| --- | --- | --- |
| `aut` | Logins. `who` came from address `frm` to machine `dst`. `how`: `pwd` password, `tkn` session token, `key` key. `ok`: 1 or 0 | `{"t":0,"who":"saul","frm":"10.48.3.165","dst":"shelf","how":"tkn","ok":1}` |
| `net` | Connections. `prt` is the port. `up` is kB from `src` to `dst`, `dn` is kB back | `{"t":0,"src":"10.48.3.165","dst":"192.0.2.121","prt":443,"up":53,"dn":877}` |
| `run` | Program starts on machine `box`. `par` parent program, `img` new program, `arg` short tag for what it does | `{"t":0,"box":"desk1","who":"tess","par":"shell","img":"sheet","arg":"doc"}` |
| `dat` | Use of a data store. `op`: `r` read, `w` write, `d` delete. `cnt` is the number of items | `{"t":0,"box":"shelf","who":"kira","obj":"staff","op":"r","cnt":9}` |
| `msg` | Mail. `rcp` receiver, `snd` sender (a person or an outside domain), `kind`: `none`, `link` or `file` | `{"t":2,"rcp":"nir","snd":"orbitdesk.example","kind":"file"}` |
| `chg` | Configuration changes. `what`: `grant` more rights, `newkey` new login key, `fwd` mail forwarding, `task` scheduled task. `tgt` is the person or machine changed | `{"t":6,"id":"c4251","box":"intake","who":"rina","what":"task","tgt":"intake"}` |

`inventory()` lists machines (name, address, role), internal networks, people (job, desk, usual stores),
service accounts and data stores. `tables()` lists the columns.

## Actions

`act(name, args)` gives `{"ok": bool, "error": text or None}`. `ok` means "accepted", not "correct".
An action lands 1 or 2 ticks later. At most 4 actions can wait at one time.

| Action | Argument | Effect | Cost if wrong |
| --- | --- | --- | --- |
| `cut_route` | `addr` | Drops all traffic with one outside address, for the whole game | 4 |
| `quarantine` | `box` | Takes a machine off the network, for the whole game | 12 (server 17) |
| `roll_back` | `box` | Restores a machine from a clean image. Removes planted programs and tasks. Offline for 5 ticks | 7 (server 12) |
| `reset_login` | `who` | Ends all sessions of an account and changes its secret. The owner cannot work for 5 ticks. Does not undo `chg` rows | 5 |
| `undo_change` | `id` | Reverts one `chg` row | 4 |
| `lock_store` | `obj` | Freezes a data store for 12 ticks | 6 |

Example: `w.act("reset_login", {"who": "kira"})`

An action is wrong if the attacker never controlled or used the target. A correct action still costs 0.5
(1 for `quarantine` and `lock_store`). The attacker can continue another way after it loses something.

## Score

`score()` is meaningful only when the game has ended. The total is the base minus all action costs, between 0 and 100.

| End of game | Base |
| --- | --- |
| Attacker gave up | 70, plus up to 30 for stopping it early in its plan |
| Time ended, attacker still active | 50 |
| Attacker reached its goal | up to 20, more if it took longer |
| Ordinary day | 100 |

## Rules for your agent

It may use only `tables`, `query`, `inventory`, `actions`, `act` and `status`.
`judge()`, `truth()`, attributes that start with `_` and the file `attacker.py` are for the organisers and for scoring after the game.
