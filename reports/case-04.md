# Case 04: Routine Administrative Vulnerability Scan Activity

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 09-12-2026 |
| Alert / rule name | Internal Network Port Scan Detected |
| Severity | Medium |
| Verdict | **False Positive** |

## 1. Scenario
An IDS/firewall rule fired when internal host `10.10.5.20` sent rapid TCP SYN probes across ports `21-443` and `3389` targeting server subnet `10.20.0.0/24`, triggering suspected lateral reconnaissance alerts.

## 2. Tools used
- LetsDefend: Checked source asset inventory, firewall logs, and active change tickets
- Internal CMDB / Change Log: Verified authorized security scanner schedule

## 3. Evidence
Firewall telemetry snippet:
```text
Dec 09 01:00:12 src=10.10.5.20 dst=10.20.0.15 dpt=22 proto=TCP flags=SYN action=allowed
Dec 09 01:00:12 src=10.10.5.20 dst=10.20.0.15 dpt=443 proto=TCP flags=SYN action=allowed
Dec 09 01:00:13 src=10.10.5.20 dst=10.20.0.16 dpt=3389 proto=TCP flags=SYN action=allowed
```

Asset & Change Record:
```text
Hostname: srv-sec-scan01 (10.10.5.20) | Owner: SecOps Vulnerability Management
Change Ticket: CHG-2026-1142 | Window: Wed 01:00-03:00 UTC (Weekly authorized Nmap/vuln scan)
```

| Indicator | Type | Result |
|-----------|------|--------|
| `10.10.5.20` | IP | Authorized internal vulnerability scanner (`srv-sec-scan01`) |

## 4. Analysis
1. 01:00 UTC - `10.10.5.20` initiated sequential port discovery against `10.20.0.0/24`.
2. 01:05 UTC - Asset lookup identified `10.10.5.20` as `srv-sec-scan01`, owned by the SecOps team.
3. 01:08 UTC - Confirmed active change ticket `CHG-2026-1142` covering the exact 01:00-03:00 UTC scan window and target subnet.

**Verdict reasoning:** Confirmed **False Positive** (benign authorized activity) because the source IP belongs to the corporate vulnerability scanner operating within its approved change window. Unauthorized attacker reconnaissance was ruled out by asset ownership, matching scan timing, and absence of exploit attempts.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Discovery | Network Service Discovery | T1046 |

## 6. Verdict and recommendation
**Verdict:** False Positive - Activity matches the scheduled weekly vulnerability scan from authorized scanner `srv-sec-scan01`.

**Recommended actions:**
- No containment required; close the alert as benign authorized activity referencing `CHG-2026-1142`.
- No eradication needed; verify scan completion at 03:00 UTC.
- Tune the IDS port-scan rule to suppress or downgrade alerts sourced from `10.10.5.20` during approved maintenance windows.

## 7. Lessons learned
Always verify asset ownership and change-management schedules before escalating internal scanning alerts so SOC queues stay focused on real threats.
