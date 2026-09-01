---
name: soc-triage
description: Triage procedure for a fetched Elastic SIEM alert - decide investigate vs benign_pattern vs duplicate, estimate severity, and produce investigation questions. Used as step 2 of soc-investigate.
version: 1.0.0
---

# Alert Triage

Input: the alert evidence from `get_alert.py` (ref `alert-0`) plus the alert
group JSON. Output: **only** the JSON contract below, saved to
`$RUN/triage.json`.

## Procedure

1. **Understand the rule.** What behavior does it detect? What would a true
   positive look like on this host/user?
2. **Check benign patterns.** Read `/opt/ai-soc/config/benign_patterns.yaml`.
   A `benign_pattern` disposition is allowed **only if BOTH** hold:
   - an entry matches this rule AND its condition matches the alert entities
     AND its `expires` date is in the future, **and**
   - you independently agree the activity is benign from the alert content.
   One of the two alone is NOT sufficient.
3. **Check for duplicates.** If `alert_count` in the group JSON is high and
   this is a repeat of the same entity/rule pair, keep disposition
   `investigate` but note the burst — volume itself can be signal
   (brute force, beaconing).
4. **Frequency context.** Run this exact guarded query (fill placeholders):
   ```
   /opt/ai-soc/venv/bin/python /opt/ai-soc/bin/es_esql.py 'FROM .alerts-security.alerts-default | WHERE kibana.alert.rule.name == "<rule_name>" AND @timestamp >= NOW() - 7d | STATS c = COUNT(*) BY host.name | SORT c DESC | LIMIT 20'
   ```
   A rule firing 500×/day across all hosts reads differently from a first-ever
   firing on one server. Record ref `esql-freq`.
5. **Write investigation questions** — at most 3, each answerable with one
   query. Good questions are specific: "What process spawned
   powershell.exe on WEB01 at 14:02?" not "Is this malicious?"

## Output contract (exact)

```json
{
  "disposition": "investigate | benign_pattern | duplicate",
  "severity_est": "low | medium | high | critical",
  "ambiguous": false,
  "benign_pattern_matched": null,
  "burst": {"is_burst": false, "count": 1},
  "investigation_questions": [
    "specific question 1",
    "specific question 2"
  ],
  "notes": "2-3 sentences max"
}
```

Set `"ambiguous": true` whenever the alert could plausibly go either way —
this triggers strong-model escalation later, which is exactly when it earns
its cost.
