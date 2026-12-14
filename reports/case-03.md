# Case 03: Suspicious Encoded PowerShell Execution

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 07-12-2026 |
| Alert / rule name | Suspicious Encoded PowerShell Execution |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An endpoint detection alert triggered on HR workstation `WS-HR-009` (`j.chen@corp.local`) when `powershell.exe` executed with hidden window and Base64-encoded command flags, followed by an outbound network attempt.

## 2. Tools used
- LetsDefend: Reviewed process creation logs, network connections, and host containment status
- VirusTotal: Checked dropped script hash and destination IP reputation

## 3. Evidence
Endpoint process log (Windows Event ID `4688`):
```text
EventID: 4688 | Host: WS-HR-009 | User: j.chen
ParentProcess: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
NewProcess: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -NoP -NonI -W Hidden -Enc <redacted_base64_payload>
```

Outbound firewall log:
```text
Dec 07 14:32:18 src=10.20.8.44 dst=192.0.2.94 dpt=443 action=allowed proc=powershell.exe
```

| Indicator | Type | Result |
|-----------|------|--------|
| `192.0.2.94` | IP | Flagged by 9 security vendors for command-and-control activity |
| `9b1d4e7f2a8c3056d1e4f7a9c2b5d803e6f1a4c7b9d2e5f801a3c6b9d2e4f7a1` | Hash | 24/70 vendors flagged dropped stage file as Trojan |

## 4. Analysis
1. 14:32 UTC - `powershell.exe` launched under user `j.chen` using `-NoP -W Hidden -Enc` parameters.
2. 14:32 UTC - Decoded command logic indicated an external retrieval routine attempting to fetch a secondary payload from `192.0.2.94`.
3. 14:33 UTC - A suspicious file was written to `%APPDATA%\Local\Temp\` and flagged by endpoint AV.

**Verdict reasoning:** Confirmed **True Positive** because encoded hidden PowerShell execution on a non-IT workstation contacted a known malicious external IP. Approved IT administration was ruled out after confirming no software deployment or change ticket existed for `WS-HR-009`.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Execution | Command and Scripting Interpreter | T1059 |
| Command and Control | Application Layer Protocol | T1071 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Obfuscated PowerShell execution attempted external payload retrieval from a flagged C2 IP.

**Recommended actions:**
- Isolate `WS-HR-009` from the network and block `192.0.2.94` at the perimeter firewall and proxy.
- Quarantine the dropped file, inspect scheduled tasks/registry run keys, and run a full EDR scan.
- Restrict PowerShell execution via Constrained Language Mode and alert on `-EncodedCommand` outside approved admin tools.

## 7. Lessons learned
Non-administrative workstations rarely need encoded or hidden PowerShell execution; correlating command-line flags with outbound network logs rapidly confirms malicious intent.
