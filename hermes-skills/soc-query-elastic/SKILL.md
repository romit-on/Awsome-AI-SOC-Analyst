---
name: soc-query-elastic
description: How to write safe, correct ES|QL and EQL queries against the on-prem Elastic SIEM through the guarded es_esql.py and es_eql.py tools. Load when crafting any Elasticsearch query - includes ECS field cheatsheet, syntax rules, and worked examples.
version: 1.0.0
---

# Querying Elastic (guarded)

All queries run through the guard layer. It will: reject non-allowlisted
indices, inject `@timestamp >= NOW() - 30d` if you forgot a time bound, and
cap/append `LIMIT 500`. A `guard_violation` response means fix the query —
do not try to work around the guard.

## ES|QL essentials

Shape: `FROM <index> | WHERE ... | KEEP/STATS/EVAL ... | SORT ... | LIMIT n`

- Strings use `==` and double quotes: `host.name == "WEB01"`
- Wildcards: `process.name LIKE "power*"` · regex: `RLIKE "pow.+"`
- Case-insensitive compare: `TO_LOWER(process.name) == "powershell.exe"`
- Time: `@timestamp >= NOW() - 24h` (always include a tight bound yourself —
  narrower than the guard's 30 d default is faster and cleaner)
- Multi-index: `FROM logs-*,winlogbeat-*`
- Aggregate: `| STATS c = COUNT(*), first = MIN(@timestamp) BY user.name`
- Keep output narrow: `| KEEP @timestamp, host.name, process.command_line`

## ECS field cheatsheet (the fields that answer 90% of questions)

| Question about | Fields |
|---|---|
| Process activity | `process.name`, `process.command_line`, `process.parent.name`, `process.parent.command_line`, `process.pid`, `process.hash.sha256` |
| Authentication | `event.category:"authentication"`, `event.outcome` (`success`/`failure`), `user.name`, `source.ip`, `winlog.event_id` (4624/4625/4672) |
| Network | `source.ip`, `destination.ip`, `destination.port`, `network.protocol`, `network.direction` |
| DNS | `dns.question.name`, `dns.answers.data` |
| Web | `url.full`, `url.domain`, `http.request.method`, `user_agent.original` |
| Files | `file.path`, `file.name`, `file.hash.sha256`, `event.action` (`creation`/`deletion`) |
| General | `event.dataset`, `event.category`, `event.action`, `event.code`, `message` |

## Worked examples

Failed logons for a user, grouped by source:
```
FROM logs-*,winlogbeat-* | WHERE user.name == "jdoe" AND event.category == "authentication" AND event.outcome == "failure" AND @timestamp >= NOW() - 24h | STATS c = COUNT(*) BY source.ip | SORT c DESC | LIMIT 50
```

What did a suspicious process spawn:
```
FROM logs-*,winlogbeat-* | WHERE process.parent.name == "winword.exe" AND event.category == "process" AND @timestamp >= NOW() - 48h | KEEP @timestamp, host.name, process.name, process.command_line | SORT @timestamp ASC | LIMIT 100
```

Outbound connections from a host to rare destinations:
```
FROM logs-* | WHERE host.name == "WEB01" AND network.direction == "outbound" AND @timestamp >= NOW() - 24h | STATS c = COUNT(*) BY destination.ip, destination.port | SORT c ASC | LIMIT 40
```

First-time-seen check (did this ever happen before the alert window):
```
FROM logs-* | WHERE user.name == "svc-app" AND event.action == "logged-in" AND @timestamp >= NOW() - 30d | STATS first = MIN(@timestamp), c = COUNT(*) BY host.name | LIMIT 50
```

## EQL — use for ordered behavior (sequences)

```
/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/es_eql.py 'logs-*' 'sequence by host.name with maxspan=5m
  [process where process.name == "cmd.exe"]
  [network where destination.port == 4444]' --lookback 7d
```
Rules: sequences **must** declare `maxspan`; categories are `process`,
`network`, `file`, `authentication`, `registry`, `library`, or `any`.

## Anti-patterns (will fail or waste iterations)

- Kibana/KQL syntax (`host.name: WEB01`) inside ES|QL — wrong language.
- `SELECT` — this is not SQL; start with `FROM`.
- Querying `.internal*`, `.kibana*`, `.security*` — guard-blocked.
- Broad `FROM logs-*` with no `WHERE` — you'll get 500 random rows.
- Re-running the same failing query unchanged — read the error, fix, retry
  once; after 2 failures on one question, record "unanswerable" and move on.
