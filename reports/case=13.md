# Case 13: USB Removable Media Policy Violation and Execution Attempt

| Field | Details |
|-------|---------|
| Platform | BTLO |
| Date investigated | 13-12-2026 |
| Alert / rule name | Unauthorized USB Mass Storage & Execution Attempt |
| Severity | Medium |
| Verdict | **True Positive** |

## 1. Scenario
A DLP and endpoint control alert fired on engineering workstation `WS-ENG-007` (`p.singh@corp.local`) when an unapproved USB drive was mounted and an `AutoRun` executable attempt was blocked.

## 2. Tools used
- BTLO: Reviewed endpoint USB device control logs and Windows Event ID `4688`
- VirusTotal: Checked blocked executable hash from the removable volume

## 3. Evidence
Endpoint device control & process log:
```text
2026-12-13 11:22:05 UTC | Host: WS-ENG-007 | Device: USBSTOR\Disk&Ven_Generic&Prod_Flash_Disk | Drive: E:\
2026-12-13 11:22:18 UTC | BlockedProcess: E:\setup_driver.exe | Parent: explorer.exe | Action: Blocked by Policy
```

| Indicator | Type | Result |
|-----------|------|--------|
| `5f9c4e2a1b8d7036c4e2a0f9b8d7c6e5a4f3b2c1d0e9f8a7b6c5d4e3f2a1b0c9` | Hash | `E:\setup_driver.exe` flagged 18/70 as Worm/AutoRun |

## 4. Analysis
1. 11:22 UTC - Unregistered USB flash drive mounted as `E:\` on `WS-ENG-007`.
2. 11:22 UTC - User attempted to launch `E:\setup_driver.exe` from Windows Explorer, which EDR policy blocked immediately.
3. 11:26 UTC - VirusTotal confirmed the executable hash is associated with removable-media malware; no files were copied to local disk.

**Verdict reasoning:** Confirmed **True Positive** because a policy-restricted USB device contained a confirmed malicious executable that the user attempted to run. Approved IT hardware provisioning was ruled out because the USB serial ID is not on the corporate encrypted-media allowlist.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Initial Access | Replication Through Removable Media | T1091 |
| Execution | User Execution | T1204 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Unauthorized USB flash drive containing malware was connected and execution was attempted.

**Recommended actions:**
- Confiscate and sanitize/quarantine the physical USB drive; verify `WS-ENG-007` remains clean via full EDR scan.
- Contact `p.singh` to determine drive origin and reinforce removable media security policy.
- Enforce hardware-ID allowlisting to block unencrypted/unapproved USB mass storage devices at mount time.

## 7. Lessons learned
Preventive execution blocking on removable drives stops worm propagation early, even when a device temporarily bypasses physical awareness.
