# Case 10: Web Application SQL Injection Attempt in Access Logs

| Field | Details |
|-------|---------|
| Platform | CyberDefenders |
| Date investigated | 10-12-2026 |
| Alert / rule name | WAF / Web Log SQL Injection Pattern Detected |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
A SIEM alert fired on public web server `srv-web-prod01` (`10.30.1.10`) after Apache access logs recorded repeated HTTP requests containing SQL syntax probes targeting `/catalog/item.php`.

## 2. Tools used
- CyberDefenders: Inspected Apache access logs and application error logs
- AbuseIPDB: Checked external attacker IP reputation

## 3. Evidence
Apache `/var/log/apache2/access.log` snippet:
```text
203.0.113.55 - - [10/Dec/2026:16:04:11 +0000] "GET /catalog/item.php?id=42 HTTP/1.1" 200 4120 "-" "sqlmap/1.8"
203.0.113.55 - - [10/Dec/2026:16:04:15 +0000] "GET /catalog/item.php?id=<sqli_probe_redacted> HTTP/1.1" 500 528 "-" "sqlmap/1.8"
203.0.113.55 - - [10/Dec/2026:16:04:22 +0000] "GET /catalog/item.php?id=<sqli_probe_redacted> HTTP/1.1" 403 312 "-" "sqlmap/1.8"
```

| Indicator | Type | Result |
|-----------|------|--------|
| `203.0.113.55` | IP | Flagged on AbuseIPDB (92% confidence) for web exploitation scans |

## 4. Analysis
1. 16:04 UTC - External IP `203.0.113.55` probed `/catalog/item.php` using `sqlmap/1.8` user-agent.
2. 16:04 UTC - An early probe triggered an HTTP `500` database syntax error before WAF blocking rules began returning `403`.
3. 16:12 UTC - Reviewed database and response size logs; no bulk data exfiltration or `200` responses occurred on malformed queries.

**Verdict reasoning:** Confirmed **True Positive** because automated SQL injection tooling actively targeted a live application parameter and triggered an HTTP `500` backend error. Legitimate user browsing or authorized scanning was ruled out by the `sqlmap` user-agent, abusive IP history, and lack of scheduled testing.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Initial Access | Exploit Public-Facing Application | T1190 |

## 6. Verdict and recommendation
**Verdict:** True Positive - External attacker ran automated SQL injection probes against `/catalog/item.php`.

**Recommended actions:**
- Block `203.0.113.55` at the WAF and edge firewall.
- Escalate the HTTP `500` error on `/catalog/item.php` to AppSec/Dev to enforce parameterized queries and suppress verbose DB errors.
- Review WAF rule sensitivity so `sqlmap` and malformed query patterns block on first request.

## 7. Lessons learned
Even when a WAF blocks follow-up requests, an initial HTTP `500` response signals an unparameterized input that developers must fix.
