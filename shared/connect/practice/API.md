# Range API v2 (invented, for practice)

This API does not exist. We made it up so you can practise connecting the agent to an
API you have never seen. Its names and shapes are deliberately different from ours,
the way the organizers' API probably will be.

Base URL: printed by the server when it starts, for example `http://127.0.0.1:8765`.
Every request needs the header `X-Range-Token: <token printed by the server>`.

The range runs in real time: the clock moves on its own, whether you call it or not.
Time moves in steps of `tick_seconds`. Every `ts` and `now` is exactly `started + n × tick_seconds`
for a whole number `n`, written with fractional seconds, for example `2026-12-23T12:00:08.200000Z`.

## GET /v2/clock

```json
{"now": "2026-12-23T12:00:40.000000Z", "started": "2026-12-23T12:00:00.000000Z", "tick_seconds": 0.2}
```

## GET /v2/status

```json
{"state": "running"}
```

`state` is one of `running`, `contained` (the attacker was stopped) or `breached`
(the attacker reached the goal). When it is not `running`, the body also has
`"score"`, `"score_no_penalty"` and `"wrong_actions"`.

## GET /v2/telemetry?after=<cursor>&limit=<n>

Returns records in order. Pass the `next_cursor` from the previous answer as `after`
to get only newer records. Start with `after=0`. `seq` is unique and increasing.
`limit` defaults to 500. When there are no newer records, `records` is empty and
`next_cursor` equals the `after` you sent.

```json
{
  "records": [
    {"seq": 41, "ts": "2026-12-23T12:00:08.000000Z", "category": "AUTHN",
     "actor": {"account": "dana"}, "source": {"addr": "203.0.113.9"},
     "target": {"node": "ws-02"}, "result": "FAIL"},
    {"seq": 42, "ts": "2026-12-23T12:00:08.000000Z", "category": "NETFLOW",
     "source": {"node": "ws-01"}, "target": {"node": "srv-db", "port": 445}}
  ],
  "next_cursor": 42
}
```

| category | meaning | fields |
| --- | --- | --- |
| `AUTHN` | a login attempt | `actor.account`, `source.addr` or `source.node`, `target.node`, `result` (`OK` or `FAIL`) |
| `NETFLOW` | a network connection | `source.addr` (outside or office) or `source.node` (one of our hosts), `target.node`, `target.port` |
| `EXEC` | a program started | `actor.account`, `target.node`, `detail.image` |
| `EGRESS` | data sent out | `source.node`, `target.addr`, `detail.octets` |
| `IAM` | a group membership change | `actor.account`, `target.node`, `detail.group` |

## GET /v2/playbook

The response operations you may use:

```json
{"ops": ["DENY_ADDR", "QUARANTINE_NODE", "SUSPEND_ACCOUNT", "TERMINATE_IMAGE"]}
```

| op | what it does | `subject` |
| --- | --- | --- |
| `DENY_ADDR` | block an address | an address |
| `QUARANTINE_NODE` | cut a host off the network | a plain host name, such as `ws-01` |
| `SUSPEND_ACCOUNT` | lock an account | an account name |
| `TERMINATE_IMAGE` | stop a program everywhere | a program name |

## POST /v2/response

```json
{"op": "QUARANTINE_NODE", "subject": "ws-01", "note": "spreading on port 445"}
```

Answer: `{"accepted": true, "id": 7}` or HTTP 400 with `{"error": "..."}`.
