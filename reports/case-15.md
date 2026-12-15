# Case 15: Automated Vulnerability Scanner Traffic on Web Server

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 14-12-2026 |
| Alert / rule name | High Rate of 404 Errors / Web Directory Enumeration |
| Severity | Low |
| Verdict | **False Positive** |

## 1. Scenario
A web server monitoring rule alerted on `srv-web-stage02` (`10.30.2.25`) after Nginx access logs recorded over 3,000 HTTP `404` responses within five minutes from an internal IP.

## 2. Tools used
- LetsDefend: Reviewed Nginx access logs and internal source IP inventory
- Vulnerability Management Console: Confirmed active web application scan schedule

## 3. Evidence
Nginx `/var/log/nginx/access.log` snippet:
```text
10.10.5.25 - - [14/Dec/2026:02:10:04 +0000] "GET /admin/login HTTP/1.1" 404 162 "-" "Nessus/10.8 (Authorized-Scanner)"
10.10.5.25 - - [14/Dec/2026:02:10:05 +0000] "GET /backup.zip HTTP/1.1" 404 162 "-" "Nessus/10.8 (Authorized-Scanner)"
```

Scan schedule record:
```text
Scanner: srv-vuln-web01 (10.10.5.25) | Target: Staging Web Tier (10.30.2.0/24)
Ticket: CHG-2026-1198 | Schedule: Mon 02:00-04:00 UTC
```

| Indicator | Type | Result |
|-----------|------|--------|
| `10.10.5.25` | IP | Internal authorized web vulnerability scanner (`srv-vuln-web01`) |

## 4. Analysis
1. 02:10 UTC - `10.10.5.25` sent automated directory and file discovery requests to `srv-web-stage02`.
2. 02:14 UTC - Inspected user-agent and source IP; matched internal Nessus scanner `srv-vuln-web01`.
3. 02:17 UTC - Verified change ticket `CHG-2026-1198` authorizing weekly staging web scans during 02:00-04:00 UTC.

**Verdict reasoning:** Confirmed **False Positive** (benign authorized scan) because the traffic originated from the dedicated internal scanner under an active change ticket. Unauthorized directory brute-forcing was ruled out by internal asset attribution, matching maintenance timing, and lack of exploitation traffic.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Reconnaissance | Active Scanning | T1595 |

## 6. Verdict and recommendation
**Verdict:** False Positive - Routine scheduled web vulnerability assessment from authorized scanner `10.10.5.25`.

**Recommended actions:**
- No containment required; close alert referencing `CHG-2026-1198`.
- No remediation needed; confirm scan finishes cleanly by 04:00 UTC.
- Whitelist `10.10.5.25` from low-severity 404 spike alerts on staging servers during scheduled scan hours.

## 7. Lessons learned
Correlating high-404 web alerts with internal scanner IPs and user-agents prevents false escalations during scheduled vulnerability assessments.
