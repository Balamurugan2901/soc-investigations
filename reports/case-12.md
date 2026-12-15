# Case 12: Authorized Penetration Test Triggering Port Scan Alert

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 12-12-2026 |
| Alert / rule name | Multiple Service Discovery Probes Across DMZ |
| Severity | Medium |
| Verdict | **False Positive** |

## 1. Scenario
An IDS rule triggered after external IP `198.51.100.200` conducted TCP port scans and service banner checks against the corporate DMZ range (`203.0.113.0/28`).

## 2. Tools used
- LetsDefend: Checked perimeter firewall logs and target service responses
- Security Governance Tracker: Verified authorized Rules of Engagement (RoE) and source IP allowlist

## 3. Evidence
Perimeter firewall log snippet:
```text
Dec 12 10:05:01 src=198.51.100.200 dst=203.0.113.10 dpt=22 proto=TCP flags=SYN action=dropped
Dec 12 10:05:02 src=198.51.100.200 dst=203.0.113.10 dpt=443 proto=TCP flags=SYN action=allowed
```

Authorization record:
```text
Engagement: Q4 External Penetration Test | Vendor: Acme Red Team | Ticket: SEC-2026-089
Authorized Source IP: 198.51.100.200 | Window: 07-12-2026 to 18-12-2026
```

| Indicator | Type | Result |
|-----------|------|--------|
| `198.51.100.200` | IP | Registered authorized penetration-testing source (`SEC-2026-089`) |

## 4. Analysis
1. 10:05 UTC - `198.51.100.200` probed common service ports across the DMZ subnet.
2. 10:09 UTC - Cross-checked source IP against active security engagements and confirmed an exact match to `SEC-2026-089`.
3. 10:12 UTC - Verified scope compliance; traffic targeted only in-scope DMZ assets within the approved window.

**Verdict reasoning:** Confirmed **False Positive** (authorized security testing) because the source IP and target subnet match the signed Q4 penetration test Rules of Engagement (`SEC-2026-089`). Opportunistic external attacker reconnaissance was ruled out by exact IP attribution and approved engagement dates.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Discovery | Network Service Discovery | T1046 |

## 6. Verdict and recommendation
**Verdict:** False Positive - Expected reconnaissance traffic from an authorized external penetration test (`SEC-2026-089`).

**Recommended actions:**
- No IP blocking or containment required; log the alert under engagement `SEC-2026-089`.
- No eradication needed; continue passive monitoring to confirm no out-of-scope targets are probed.
- Tag authorized red-team IPs in the SIEM watchlist during active test windows while retaining audit visibility.

## 7. Lessons learned
Maintaining an up-to-date authorized testing calendar in the SIEM prevents wasted escalation effort during scheduled exercises.
