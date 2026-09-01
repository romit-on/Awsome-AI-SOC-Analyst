# Kibana Cases API — verified against 8.19.12

All Cases API calls need headers:
`Authorization: ApiKey <write key>`, `kbn-xsrf: <anything>`,
`elastic-api-version: 2023-10-31`.

## Create a case
```
POST /api/cases
{
  "title": "...",
  "description": "<markdown>",
  "severity": "low|medium|high|critical",
  "tags": ["..."],
  "owner": "securitySolution",
  "connector": {"id":"none","name":"none","type":".none","fields":null},
  "settings": {"syncAlerts": false}
}
```

## Attach source alerts to a case
```
POST /api/cases/{case_id}/comments
{
  "type": "alert",
  "alertId": ["<id1>", "<id2>"],              # array OK (whole group at once); single string also OK
  "index": ".alerts-security.alerts-default",  # the alerts index/alias
  "rule": {"id": "<rule_uuid>", "name": "<rule_name>"},
  "owner": "securitySolution"
}
```
Pitfalls (verified):
- `rule.id` is REQUIRED — name-only returns `400 "Invalid value undefined
  supplied to comment"`. This is why finding.json must carry `rule_uuid`.
- `owner` MUST be `"securitySolution"` for security alerts.
- On success the case's `totalAlerts` increments (check via `GET /api/cases/{id}`).

`bin/case_write.py` performs this automatically when `finding.json` carries
`alert_ids` + `rule_uuid` (added 2026-08-30). It reports the result under
`out["attach"] = {"attached_alerts": N}` and degrades gracefully (skip with a
note/error) if either field is missing or the call fails — a failed attach
does NOT fail the case creation.

## Read / find / delete
```
GET    /api/cases/_find?perPage=N&sortField=createdAt&sortOrder=desc
GET    /api/cases/{id}/comments     # returns a bare JSON ARRAY (not {comments:[...]})
DELETE /api/cases?ids=%5B%22<id>%22%5D   # URL-encoded ["<id>"]
```

## Alert workflow status (Detection Engine)
```
POST /api/detection_engine/signals/status  {"signal_ids":[...], "status":"acknowledged"}
```
Ceiling for the AI is `acknowledged`. `closed` requires `ALLOW_CLOSE=1` AND
`--approved-by <human>` (enforced in `bin/alert_status.py`).
