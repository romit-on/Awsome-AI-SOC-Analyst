---
name: soc-atk-identity
description: Investigation playbook for identity and cloud account compromise across Okta, Entra ID / Azure AD, and 1Kosmos. Load when an alert involves impossible-travel logins, MFA fatigue/bombing, new MFA device or method registration, token theft, risky sign-ins, or OAuth consent grants. Covers T1078.004, T1621, T1556, T1528.
version: 1.0.0
---

# Identity / Cloud Account Compromise (T1078.004, T1621, T1556)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`.
Adapt indices to your identity datasets (okta.system, azure.signinlogs, entra, 1kosmos).

## MITRE
T1078.004 cloud accounts · T1621 MFA request generation (fatigue) · T1556.006 modify auth process / MFA · T1528 steal app access token · T1098.005 register alternate MFA.

## Investigate
1. Sign-in pattern for the user — outcomes, locations, IPs (impossible travel):
   `FROM logs-* | WHERE user.name == "<user>" AND event.dataset LIKE "*signin*" AND @timestamp >= NOW() - 24h | STATS c = COUNT(*), ips = COUNT_DISTINCT(source.ip), countries = COUNT_DISTINCT(source.geo.country_name) BY event.outcome | LIMIT 10`
2. MFA fatigue — many pushes then a success (attacker spammed until approved):
   `FROM logs-* | WHERE user.name == "<user>" AND (event.action LIKE "*mfa*" OR event.action LIKE "*verify*") AND @timestamp >= NOW() - 12h | STATS c = COUNT(*) BY event.action, event.outcome | SORT c DESC | LIMIT 20`
3. Post-compromise identity changes — new MFA method, mailbox rule, OAuth consent:
   `FROM logs-* | WHERE user.name == "<user>" AND (event.action LIKE "*register*security*info*" OR event.action LIKE "*add*method*" OR event.action LIKE "*consent*" OR event.action LIKE "*inbox*rule*") AND @timestamp >= NOW() - 24h | KEEP @timestamp, event.action, source.ip | LIMIT 20`

## TP vs FP
- **TP:** success from a new country/IP after failures, MFA bombing followed by an approval, a new MFA device registered from a foreign IP, mailbox rule / OAuth grant right after login. This is account takeover — escalate.
- **FP:** VPN/travel (verify with the user's known pattern), corporate IP ranges, legitimate self-service MFA enrollment during onboarding.

## Escalate if
Any successful risky sign-in plus a post-login identity/persistence change. Recommend session revocation and password + MFA reset (human action); name the exact changes to reverse.
