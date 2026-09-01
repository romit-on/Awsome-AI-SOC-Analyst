---
name: soc-atk-c2
description: Investigation playbook for command-and-control and beaconing. Load when an alert involves periodic outbound connections, rare/new external destinations, DNS tunneling, suspicious user-agents or JA3, connections to known-bad infrastructure, or long-lived sessions. Covers T1071, T1571, T1573, T1008.
version: 1.0.0
---

# Command & Control / Beaconing (T1071, T1571, T1573)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1071 application-layer (HTTP/DNS) · T1571 non-standard port · T1573 encrypted channel · T1008 fallback channels · T1572 tunneling.

## Investigate
1. Beacon shape — regularity is the tell; count connections per destination and look for steady cadence:
   `FROM logs-* | WHERE host.name == "<host>" AND network.direction == "outbound" AND @timestamp >= NOW() - 24h | STATS conns = COUNT(*), bytes = SUM(destination.bytes) BY destination.ip, destination.port | SORT conns DESC | LIMIT 30`
2. Rare destinations — first-seen externals from this host (novelty beats volume for C2):
   `FROM logs-* | WHERE host.name == "<host>" AND network.direction == "outbound" AND @timestamp >= NOW() - 7d | STATS first = MIN(@timestamp), c = COUNT(*) BY destination.ip | SORT first DESC | LIMIT 30`
3. DNS tunneling — high query volume / long labels to one domain:
   `FROM logs-* | WHERE host.name == "<host>" AND @timestamp >= NOW() - 24h AND dns.question.name IS NOT NULL | STATS q = COUNT(*), names = COUNT_DISTINCT(dns.question.name) BY dns.question.registered_domain | SORT q DESC | LIMIT 20`

Always `extract_iocs.py` the destinations/domains and `opencti_enrich.py --stdin` — C2 is where TI matters most (KEV/OTX/known-bad).

## TP vs FP
- **TP:** regular-interval beacons to a rare/newly-registered destination, matching TI, uniform small payloads, odd port or JA3. Jitter doesn't rule it out.
- **FP:** CDNs, telemetry, software update checks, monitoring agents — high volume but to well-known reputable infrastructure with TI "known good" and business justification.

## Escalate if
Any destination matches threat intel, or beaconing coincides with prior execution/persistence on the same host. Recommend perimeter block for confirmed-bad IPs (human action).
