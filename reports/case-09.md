# Case 09: Authorized Scheduled PowerShell Inventory Script

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 08-12-2026 |
| Alert / rule name | PowerShell Script Execution on Multiple Endpoints |
| Severity | Low |
| Verdict | **False Positive** |

## 1. Scenario
An endpoint alert fired after `powershell.exe` executed a local `.ps1` script across 12 workstations in the IT support OU, matching behavioral heuristics for automated enumeration.

## 2. Tools used
- LetsDefend: Reviewed Windows Event ID `4688`, parent process tree, and script path
- Internal CMDB / IT Runbook: Verified scheduled maintenance task and signing certificate

## 3. Evidence
Windows Event ID `4688`:
```text
EventID: 4688 | Host: WS-IT-004 | User: SYSTEM
ParentProcess: C:\Windows\System32\svchost.exe (Task Scheduler)
NewProcess: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -ExecutionPolicy Bypass -File C:\ProgramData\ITOps\asset_inventory.ps1
```

| Indicator | Type | Result |
|-----------|------|--------|
| `8f14e45fceea167a5a36dedd4bea2543d8e7b2c1a9f0e4d3c2b1a0f9e8d7c6b5` | Hash | Clean (0/70); signed by internal `Corp-IT-CodeSign` cert |

## 4. Analysis
1. 03:00 UTC - Task Scheduler launched `asset_inventory.ps1` as `SYSTEM` across 12 endpoints.
2. 03:04 UTC - Inspected script contents and signature; it collects OS patch level and disk metrics into the internal inventory share.
3. 03:08 UTC - Confirmed recurring weekly schedule documented in IT Operations runbook `RUN-IT-042`.

**Verdict reasoning:** Confirmed **False Positive** (benign administrative activity) because the script is digitally signed by `Corp-IT-CodeSign`, resides in a protected administrative path, and runs on a documented schedule. Lateral attacker enumeration was ruled out due to valid internal code-signing, predictable 03:00 UTC execution, and absence of external network connections.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Execution | Command and Scripting Interpreter | T1059 |

## 6. Verdict and recommendation
**Verdict:** False Positive - Benign scheduled asset inventory script signed and managed by IT Operations.

**Recommended actions:**
- No containment required; close alert as authorized administrative activity.
- No eradication needed; document `RUN-IT-042` in the SOC shift handover notes.
- Tune the detection rule to exclude scripts signed by the trusted `Corp-IT-CodeSign` certificate.

## 7. Lessons learned
Validating digital signatures and parent Task Scheduler context prevents unnecessary escalation of routine IT automation.
