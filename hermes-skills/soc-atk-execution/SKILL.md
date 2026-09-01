---
name: soc-atk-execution
description: Investigation playbook for suspicious process execution and living-off-the-land binaries (LOLBins). Load when an alert involves powershell, cmd, wscript, mshta, rundll32, regsvr32, certutil, bitsadmin, wmic, encoded commands, or an office app spawning a shell. Covers T1059 and T1218.
version: 1.0.0
---

# Suspicious Execution / LOLBins (T1059, T1218)

Tools via `/opt/ai-soc/venv/bin/python /opt/ai-soc/bin/<tool>`. Pull the specific
process events (this is one of the few times raw rows are right) but cap ~20.

## MITRE
T1059.001 PowerShell · T1059.003 cmd · T1059.005 VBScript · T1218 signed-binary proxy (rundll32/regsvr32/mshta) · T1027 obfuscated/encoded.

## Investigate
1. The process and its lineage — parent tells you almost everything:
   `FROM logs-*,winlogbeat-* | WHERE host.name == "<host>" AND process.name == "<proc>" AND @timestamp >= NOW() - 6h | KEEP @timestamp, process.parent.name, process.name, process.command_line | SORT @timestamp ASC | LIMIT 20`
2. What did it spawn (EQL child chain):
   `es_eql.py 'logs-*,winlogbeat-*' 'sequence by host.name with maxspan=5m [process where process.name == "<proc>"] [process where true]' --lookback 6h`
3. Decode intent from the command line yourself: base64/`-enc`, `IEX`, `DownloadString`, `FromBase64String`, hidden window, `bypass` execution policy.

## Red flags
- Office app (winword/excel/outlook) → cmd/powershell = macro/phishing execution.
- Encoded/compressed PowerShell, `IEX (New-Object Net.WebClient)`, download-cradles.
- LOLBins reaching the network: certutil/bitsadmin downloading, mshta with a URL.
- Signed binary loading an unusual DLL (regsvr32/rundll32 with odd paths).

## TP vs FP
- **TP:** obfuscated command line, network fetch, suspicious parent, unknown host user context.
- **FP:** admin/deploy tooling, EDR/AV, known scheduled scripts — verify the parent process and the account; legitimate automation is repetitive and from system context.

## Escalate if
Decoded command downloads/executes a payload, or the chain reaches credential access / persistence / network C2. Extract any URL/host/hash and enrich before verdict.
