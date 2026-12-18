# SOC Investigations

Hands-on SOC Level 1 alert investigations written as analyst-style incident reports.

**Author:** Balamurugan S | [LinkedIn](https://linkedin.com/in/bala-murugan-00814a248)
**Platforms used:** LetsDefend, VirusTotal, URLScan, AbuseIPDB, MXToolbox
**Frameworks:** MITRE ATT&CK, Incident Response lifecycle

## Purpose

Each report documents one alert from start to finish: what triggered, what evidence I collected, how I analyzed it, my verdict (true or false positive), and the recommended action. All cases are from simulated or training environments, not real company data.

## Investigation method

1. **Understand the alert:** what rule fired and why
2. **Collect evidence:** logs, IPs, domains, hashes, process activity, email headers
3. **Enrich:** check indicators in VirusTotal, URLScan, AbuseIPDB
4. **Analyze:** build a timeline and decide what actually happened
5. **Map to MITRE ATT&CK:** identify tactic and technique
6. **Verdict and response:** true/false positive, containment and remediation steps

## Case index

| # | Case | Alert Type | Verdict | MITRE Technique | Report |
|---|------|-----------|---------|-----------------|--------|
| 1 | Spearphishing Attachment with Malicious Macro | Phishing / Malware | True Positive | T1566 | [reports/case-01.md](reports/case-01.md) |
| 2 | SSH Brute Force Attack Followed by Successful Login | Brute Force | True Positive | T1110 | [reports/case-02.md](reports/case-02.md) |
| 3 | Suspicious Encoded PowerShell Execution | Suspicious PowerShell | True Positive | T1059 | [reports/case-03.md](reports/case-03.md) |
| 4 | Routine Administrative Vulnerability Scan Activity | Network Scanning | False Positive | T1046 | [reports/case-04.md](reports/case-04.md) |
| 5 | Credential Harvesting Phishing Email with Spoofed Login Page | Phishing / Credential Harvesting | True Positive | T1566 | [reports/case-05.md](reports/case-05.md) |
| 6 | Impossible Travel Cloud Login from Foreign IP | Impossible Travel / Account Takeover | True Positive | T1078 | [reports/case-06.md](reports/case-06.md) |
| 7 | Malware Dropper Execution via Fake Software Update | Malware Dropper | True Positive | T1204 | [reports/case-07.md](reports/case-07.md) |
| 8 | Outbound DNS Tunneling and C2 Beaconing | DNS Tunneling / C2 | True Positive | T1071 | [reports/case-08.md](reports/case-08.md) |
| 9 | Authorized Scheduled PowerShell Inventory Script | Suspicious PowerShell | False Positive | T1059 | [reports/case-09.md](reports/case-09.md) |
| 10 | Web Application SQL Injection Attempt in Access Logs | Web Attack / SQL Injection | True Positive | T1190 | [reports/case-10.md](reports/case-10.md) |
| 11 | Suspicious Scheduled Task Created for Persistence | Persistence | True Positive | T1053 | [reports/case-11.md](reports/case-11.md) |
| 12 | Authorized Penetration Test Triggering Port Scan Alert | Network Scanning | False Positive | T1046 | [reports/case-12.md](reports/case-12.md) |
| 13 | USB Removable Media Policy Violation and Execution Attempt | USB Policy Violation | True Positive | T1091 | [reports/case-13.md](reports/case-13.md) |
| 14 | Credential Dumping Attempt via LSASS Memory Access | Credential Dumping | True Positive | T1003 | [reports/case-14.md](reports/case-14.md) |
| 15 | Automated Vulnerability Scanner Traffic on Web Server | Web Scanning | False Positive | T1595 | [reports/case-15.md](reports/case-15.md) |

## Summary

- Total cases investigated: 15
- True positives: 11 | False positives: 4
- Alert categories covered: phishing, brute force, suspicious PowerShell, network & web scanning, credential harvesting, impossible travel, malware dropper, DNS tunneling, SQL injection, persistence, USB policy violation, credential dumping

## Report template

See [reports/TEMPLATE.md](reports/TEMPLATE.md).

## Tools

- **Alert triage:** LetsDefend
- **Threat intelligence:** VirusTotal, URLScan.io, AbuseIPDB
- **Email analysis:** MXToolbox header analyzer
- **Framework:** MITRE ATT&CK
