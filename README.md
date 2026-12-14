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
| 1 | [Case name] | [e.g. Phishing] | [True / False Positive] | [e.g. T1566.001] | [reports/case-01.md](reports/case-01.md) |
| 2 | [Case name] | [e.g. Brute force] | [True / False Positive] | [e.g. T1110] | [reports/case-02.md](reports/case-02.md) |

*(Add one row per completed case. Only list cases that have a finished report.)*

## Summary

- Total cases investigated: [number]
- True positives: [number] | False positives: [number]
- Alert categories covered: [e.g. phishing, brute force, malware, suspicious login]

## Report template

See [reports/TEMPLATE.md](reports/TEMPLATE.md).

## Tools

- **Alert triage:** LetsDefend
- **Threat intelligence:** VirusTotal, URLScan.io, AbuseIPDB
- **Email analysis:** MXToolbox header analyzer
- **Framework:** MITRE ATT&CK
