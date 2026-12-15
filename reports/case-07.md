# Case 07: Malware Dropper Execution via Fake Software Update

| Field | Details |
|-------|---------|
| Platform | CyberDefenders |
| Date investigated | 05-12-2026 |
| Alert / rule name | Suspicious Unsigned Installer Dropped Payload |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An EDR alert triggered on marketing workstation `WS-MKT-011` (`a.verma@corp.local`) when an unsigned browser update executable downloaded from a lookalike domain executed and dropped a secondary binary into `%APPDATA%`.

## 2. Tools used
- CyberDefenders: Analyzed Sysmon process creation logs and browser download history
- VirusTotal: Checked binary SHA256 hashes and download domain reputation

## 3. Evidence
Sysmon Event ID `1` (Process Creation):
```text
EventID: 1 | Host: WS-MKT-011 | User: a.verma
ParentImage: C:\Program Files\Google\Chrome\Application\chrome.exe
Image: C:\Users\a.verma\Downloads\Browser_Update_Setup.exe
ChildImage: C:\Users\a.verma\AppData\Roaming\svc_host_helper.exe
```

| Indicator | Type | Result |
|-----------|------|--------|
| `cdn-browser-update.example` | Domain | Flagged by 11 vendors as malware distribution site |
| `7c4a8d09ca3762af61e59520943dc26494f8941b5a2c3d4e5f6a7b8c9d0e1f2a` | Hash | `Browser_Update_Setup.exe` flagged 39/70 malicious |
| `2a1b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b` | Hash | `svc_host_helper.exe` flagged 41/70 as info-stealer |

## 4. Analysis
1. 10:41 UTC - User visited a malvertising redirect leading to `cdn-browser-update.example` and downloaded `Browser_Update_Setup.exe`.
2. 10:42 UTC - User executed the unsigned installer, which dropped `svc_host_helper.exe` into `%APPDATA%`.
3. 10:43 UTC - EDR quarantined `svc_host_helper.exe` and alerted the SOC.

**Verdict reasoning:** Confirmed **True Positive** because an unsigned binary from a flagged domain dropped an info-stealer payload in user space. Approved software patching was ruled out because corporate updates are deployed centrally via SCCM/Intune using signed packages.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Execution | User Execution | T1204 |
| Execution | Command and Scripting Interpreter | T1059 |

## 6. Verdict and recommendation
**Verdict:** True Positive - User executed a trojanized fake browser installer that dropped an info-stealer binary.

**Recommended actions:**
- Isolate `WS-MKT-011` and block `cdn-browser-update.example` at the web proxy and DNS filter.
- Remove dropped artifacts, run a full EDR scan, and reset `a.verma` domain and browser-saved credentials.
- Restrict standard users from executing unsigned binaries in `Downloads` via AppLocker/WDAC.

## 7. Lessons learned
Fake browser update lures remain common; restricting execution from user-writable folders limits dropper impact.
