# Case 06: Impossible Travel Cloud Login from Foreign IP

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 03-12-2026 |
| Alert / rule name | Impossible Travel Activity Detected |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An identity protection alert fired for finance manager `k.nair@corp.local` after two successful cloud SSO logins occurred 14 minutes apart from geographically distant locations (Bengaluru, IN and Frankfurt, DE).

## 2. Tools used
- LetsDefend: Reviewed identity sign-in logs, session tokens, and MFA telemetry
- AbuseIPDB: Checked external source IP reputation and ASN ownership

## 3. Evidence
Identity sign-in log snippet:
```text
2026-12-03 08:12:04 UTC | User: k.nair@corp.local | SrcIP: 198.51.100.15 | Loc: IN | Status: Success | UA: Edge/131
2026-12-03 08:26:19 UTC | User: k.nair@corp.local | SrcIP: 203.0.113.144 | Loc: DE | Status: Success | UA: Python-requests/2.32
```

| Indicator | Type | Result |
|-----------|------|--------|
| `203.0.113.144` | IP | Flagged on AbuseIPDB (68% confidence); commercial VPS hosting ASN |

## 4. Analysis
1. 08:12 UTC - Normal corporate login from Bengaluru (`198.51.100.15`) using standard corporate browser.
2. 08:26 UTC - Second authentication from `203.0.113.144` (VPS provider) using a scripted user-agent.
3. 08:29 UTC - Audit logs showed mailbox inbox rule creation attempting to hide external replies.

**Verdict reasoning:** Confirmed **True Positive** due to impossible travel timing, a VPS-hosted IP with a scripted user-agent, and post-login inbox rule tampering. Legitimate corporate VPN routing was ruled out after confirming the IP is not a corporate exit node and the user confirmed no travel or VPN switch.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Initial Access | Valid Accounts | T1078 |
| Persistence | Account Manipulation | T1098 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Compromised cloud credentials were abused from a foreign VPS to establish unauthorized mailbox access.

**Recommended actions:**
- Revoke all active SSO sessions for `k.nair@corp.local` and block `203.0.113.144` via conditional access.
- Reset user password, remove the unauthorized inbox rule, and verify MFA device enrollments.
- Enforce conditional access policies blocking logins from unrecognized hosting ASNs and scripted user-agents.

## 7. Lessons learned
Impossible travel paired with anomalous user-agents and immediate mailbox rule changes strongly indicates account takeover rather than VPN switching.
