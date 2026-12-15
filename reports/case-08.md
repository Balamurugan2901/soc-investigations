# Case 08: Outbound DNS Tunneling and C2 Beaconing

| Field | Details |
|-------|---------|
| Platform | BTLO |
| Date investigated | 06-12-2026 |
| Alert / rule name | High-Frequency Anomalous DNS Queries |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
A network detection rule alerted on workstation `WS-DEV-031` (`10.20.14.88`) after observing thousands of high-entropy TXT/A DNS queries at fixed 15-second intervals to an unfamiliar external domain.

## 2. Tools used
- BTLO: Inspected Sysmon DNS logs (`Event ID 22`) and network telemetry
- VirusTotal: Checked external domain age and threat intelligence feeds

## 3. Evidence
Sysmon Event ID `22` (DNS Query):
```text
EventID: 22 | Host: WS-DEV-031 | Image: C:\Users\Public\sync_agent.exe
QueryName: <high_entropy_subdomain_redacted>.cdn-sync.example
QueryStatus: 0 | QueryResults: 192.0.2.210
```

DNS volume summary:
```text
2026-12-06 13:00-13:30 UTC | Host: 10.20.14.88 | DestDomain: cdn-sync.example | Queries: 2,410 | AvgLength: 62 chars
```

| Indicator | Type | Result |
|-----------|------|--------|
| `cdn-sync.example` | Domain | Newly registered; flagged for DNS C2 beaconing |
| `192.0.2.210` | IP | Associated with C2 infrastructure in threat feeds |

## 4. Analysis
1. 13:00 UTC - Unknown binary `C:\Users\Public\sync_agent.exe` began issuing repetitive high-entropy DNS queries every 15 seconds.
2. 13:15 UTC - Query volume exceeded 2,400 requests to unique subdomains under `cdn-sync.example`.
3. 13:32 UTC - Confirmed `sync_agent.exe` is unsigned and absent from the approved developer software baseline.

**Verdict reasoning:** Confirmed **True Positive** based on fixed-interval beaconing, high-entropy subdomain labels typical of DNS tunneling, and an unapproved binary in `C:\Users\Public\`. Legitimate telemetry or CDN health checks were ruled out because standard services do not send thousands of unique encoded labels from a public folder executable.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Command and Control | Application Layer Protocol | T1071 |
| Exfiltration | Exfiltration Over Alternative Protocol | T1048 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Unauthorized binary `sync_agent.exe` used DNS tunneling for C2 beaconing.

**Recommended actions:**
- Isolate `WS-DEV-031` and sinkhole `cdn-sync.example` at the internal DNS resolver.
- Terminate and collect `sync_agent.exe` for malware triage, check persistence mechanisms, and rotate local/domain credentials.
- Enable DNS response-rate/entropy anomaly alerting and block direct outbound UDP/53 bypassing internal resolvers.

## 7. Lessons learned
Monitoring DNS query length, entropy, and periodicity exposes covert C2 channels even when HTTP/HTTPS traffic is restricted.
