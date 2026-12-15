# Case 14: Credential Dumping Attempt via LSASS Memory Access

| Field | Details |
|-------|---------|
| Platform | CyberDefenders |
| Date investigated | 13-12-2026 |
| Alert / rule name | Suspicious LSASS Memory Access via rundll32 |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An EDR and Sysmon alert triggered on finance server `SRV-APP-03` (`10.20.2.30`) after `rundll32.exe` loaded `comsvcs.dll` and requested memory-read access to `lsass.exe` to create a process dump.

## 2. Tools used
- CyberDefenders: Inspected Sysmon `Event ID 1` (process creation) and `Event ID 10` (process access)
- Windows Event Logs: Checked prior interactive logon (`Event ID 4624`) for session attribution

## 3. Evidence
Sysmon Event ID `1` & `10` snippet:
```text
EventID: 1  | Host: SRV-APP-03 | User: corp\svc_backup_admin
CommandLine: C:\Windows\System32\rundll32.exe C:\Windows\System32\comsvcs.dll <redacted_dump_args>
EventID: 10 | SourceImage: C:\Windows\System32\rundll32.exe | TargetImage: C:\Windows\System32\lsass.exe | GrantedAccess: 0x1FFFFF
```

| Indicator | Type | Result |
|-----------|------|--------|
| `rundll32.exe` -> `comsvcs.dll` | Process | Living-off-the-land technique attempting LSASS memory dump |

## 4. Analysis
1. 18:40 UTC - `svc_backup_admin` logged onto `SRV-APP-03` via RDP from an internal jump host (`Event ID 4624`).
2. 18:43 UTC - `rundll32.exe` executed `comsvcs.dll` and opened `lsass.exe` with `0x1FFFFF` access rights.
3. 18:43 UTC - EDR terminated the `rundll32.exe` process before the dump file completed writing to disk.

**Verdict reasoning:** Confirmed **True Positive** based on `rundll32.exe` invoking `comsvcs.dll` with full-access rights (`0x1FFFFF`) against `lsass.exe`. Legitimate backup or Windows crash reporting was ruled out because backup agents use VSS snapshots rather than `rundll32.exe` memory dumping, and no crash occurred.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Credential Access | OS Credential Dumping | T1003 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Living-off-the-land credential dumping attempt targeting `lsass.exe` via `comsvcs.dll`.

**Recommended actions:**
- Isolate `SRV-APP-03`, disable `svc_backup_admin`, and trace the upstream jump-host session for lateral movement.
- Rotate all privileged credentials cached on `SRV-APP-03` and check for any written `.dmp` files in `Temp` directories.
- Enable Credential Guard and LSASS RunAsPPL protection across servers to block user-mode memory reads.

## 7. Lessons learned
Sysmon Event ID `10` monitoring `lsass.exe` access rights reliably catches living-off-the-land credential dumping even without third-party hacking tools.
