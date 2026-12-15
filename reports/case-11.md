# Case 11: Suspicious Scheduled Task Created for Persistence

| Field | Details |
|-------|---------|
| Platform | BTLO |
| Date investigated | 11-12-2026 |
| Alert / rule name | Suspicious Scheduled Task Creation (schtasks.exe) |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An EDR and Windows Security log alert fired on workstation `WS-OPS-019` (`d.kim@corp.local`) when `schtasks.exe` registered a new recurring task pointing to an unsigned executable in `C:\Users\Public\`.

## 2. Tools used
- BTLO: Analyzed Windows Event IDs `4688`, `4698`, and Sysmon `Event ID 1`
- VirusTotal: Checked the referenced executable SHA256 hash

## 3. Evidence
Windows Event ID `4698` / `4688` summary:
```text
EventID: 4688 | Host: WS-OPS-019 | User: d.kim
ParentProcess: C:\Windows\System32\cmd.exe
NewProcess: C:\Windows\System32\schtasks.exe
CommandLine: schtasks.exe /Create /TN "EdgeTelemetrySync" /TR "C:\Users\Public\telemetry_upd.exe" /SC ONLOGON /F
```

| Indicator | Type | Result |
|-----------|------|--------|
| `3e7d9a1c5b8f2046a1c3e5f7b9d02468a1c3e5f7b9d02468a1c3e5f7b9d02468` | Hash | `telemetry_upd.exe` flagged 29/70 malicious |

## 4. Analysis
1. 15:18 UTC - `cmd.exe` under user `d.kim` executed `schtasks.exe` to create task `EdgeTelemetrySync` running at user logon.
2. 15:19 UTC - Verified `C:\Users\Public\telemetry_upd.exe` is unsigned and flagged as malware in VirusTotal.
3. 15:24 UTC - Checked other endpoints; no matching task name or file hash found elsewhere.

**Verdict reasoning:** Confirmed **True Positive** because a deceptive task name (`EdgeTelemetrySync`) was configured to launch an unsigned malicious binary from a public directory on logon. Legitimate Microsoft Edge updates were ruled out because Edge tasks reside under `\Microsoft\EdgeUpdate` and execute signed binaries from `Program Files`.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Persistence | Scheduled Task/Job | T1053 |
| Defense Evasion | Masquerading | T1036 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Malicious scheduled task created to persist an unsigned binary under a deceptive name.

**Recommended actions:**
- Isolate `WS-OPS-019` and delete the `EdgeTelemetrySync` scheduled task.
- Quarantine `C:\Users\Public\telemetry_upd.exe`, review `d.kim` recent email/download history for initial entry, and reset credentials.
- Alert on `schtasks.exe` creating tasks referencing `Users\Public`, `Temp`, or `AppData` directories.

## 7. Lessons learned
Attackers frequently mimic legitimate vendor names in scheduled tasks; verifying the binary path and signature exposes masquerading quickly.
