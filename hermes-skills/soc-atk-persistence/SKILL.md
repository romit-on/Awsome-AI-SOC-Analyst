---
name: soc-atk-persistence
description: Investigation playbook for persistence mechanisms. Load when an alert involves new scheduled tasks, run keys, new/modified services, WMI event subscriptions, startup folder changes, new local accounts, or cron/systemd changes. Covers T1053, T1547, T1543, T1546, T1136.
version: 1.0.0
---

# Persistence (T1053, T1547, T1543, T1546, T1136)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.

## MITRE
T1053.005 scheduled task · T1547.001 run keys / startup · T1543.003 Windows service · T1546.003 WMI subscription · T1136 create account.

## Investigate
1. New services (7045) and scheduled tasks (4698) on the host, newest first:
   `FROM winlogbeat-* | WHERE host.name == "<host>" AND event.code IN ("7045","4698") AND @timestamp >= NOW() - 24h | KEEP @timestamp, event.code, winlog.event_data.ServiceName, winlog.event_data.TaskName, winlog.event_data.ImagePath | SORT @timestamp DESC | LIMIT 20`
2. Run-key / autostart registry writes (Sysmon 13):
   `FROM winlogbeat-* | WHERE host.name == "<host>" AND event.code == "13" AND winlog.event_data.TargetObject LIKE "*CurrentVersion\\Run*" AND @timestamp >= NOW() - 24h | KEEP @timestamp, winlog.event_data.TargetObject, winlog.event_data.Details | LIMIT 20`
3. New local accounts (4720):
   `FROM winlogbeat-* | WHERE event.code == "4720" AND @timestamp >= NOW() - 24h | KEEP @timestamp, host.name, winlog.event_data.TargetUserName, winlog.event_data.SubjectUserName | LIMIT 20`

## TP vs FP
- **TP:** autostart pointing to a temp/user/appdata path, a random-named service, a task running encoded PowerShell, a new account created outside provisioning.
- **FP:** software installs, patch agents, legitimate admin tasks — the ImagePath points to a known signed product in Program Files and the actor is an authorized account.

## Escalate if
The persistence payload matches suspicious execution or C2 IOCs from the same host, or persistence is installed by a compromised/unexpected account. Extract the ImagePath/URL and enrich.
