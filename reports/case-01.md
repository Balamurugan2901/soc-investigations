# Case 01: Spearphishing Attachment with Malicious Macro

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 02-12-2026 |
| Alert / rule name | Phishing Email with Malicious Attachment |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An email security alert fired when user `m.patel@corp.local` on host `WS-FIN-014` received and opened an external `.xlsm` attachment claiming to be an overdue vendor invoice. The rule detects macro-enabled attachments spawning command-line interpreters.

## 2. Tools used
- LetsDefend: Reviewed email metadata, endpoint process logs, and host isolation controls
- MXToolbox: Analyzed SMTP headers and SPF/DMARC alignment
- VirusTotal: Checked attachment SHA256 hash and outbound destination IP reputation

## 3. Evidence
Email header snippet:
```text
From: Accounts Payable <billing@billing-notify.example>
Return-Path: <bounce-8841@mail-relay.example>
Received: from mail-relay.example (198.51.100.42) by mx.corp.local
Authentication-Results: mx.corp.local; spf=fail; dkim=none; dmarc=fail
```

Endpoint process log (Windows Event ID `4688`):
```text
EventID: 4688 | Host: WS-FIN-014 | User: m.patel
ParentProcess: C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
NewProcess: C:\Windows\System32\cmd.exe
CommandLine: cmd.exe /c powershell.exe -WindowStyle Hidden <redacted_macro_stage>
```

| Indicator | Type | Result |
|-----------|------|--------|
| `198.51.100.42` | IP | Flagged by threat feeds as phishing relay |
| `billing-notify.example` | Domain | Newly observed lookalike domain, failed DMARC |
| `4e3b8c19a7f04d2b9c6e1a8f5d3b7e20c4a91f6d8e3b2a5c7d9e1f0a2b4c6d8e` | Hash | 32/70 vendors flagged as malicious macro dropper |

## 4. Analysis
1. 09:14 UTC - External email delivered from `198.51.100.42` with `Invoice_Q4_4821.xlsm` to `m.patel@corp.local`.
2. 09:19 UTC - User opened the workbook in `EXCEL.EXE` and enabled macros.
3. 09:19 UTC - Event ID `4688` recorded `EXCEL.EXE` spawning `cmd.exe` to execute a hidden script stage.
4. 09:20 UTC - Endpoint detection blocked follow-on payload delivery and raised the alert.

**Verdict reasoning:** Confirmed **True Positive** based on failed SPF/DMARC checks, a malicious attachment hash in VirusTotal, and `EXCEL.EXE` spawning a hidden shell process. Routine vendor billing was ruled out because the sender domain was unauthorized and mismatched known vendor records.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Initial Access | Phishing | T1566 |
| Execution | User Execution | T1204 |

## 6. Verdict and recommendation
**Verdict:** True Positive - Malicious macro-enabled attachment executed a shell command from Excel after bypassing user judgment.

**Recommended actions:**
- Isolate `WS-FIN-014`, block sender domain `billing-notify.example` and IP `198.51.100.42` at the email gateway.
- Purge the email from all mailboxes, scan `WS-FIN-014` for persistence, and reset `m.patel` credentials.
- Enforce Group Policy blocking Office macros from internet-origin files and reinforce finance phishing awareness.

## 7. Lessons learned
Combining email authentication headers with parent-child process telemetry (`EXCEL.EXE` -> `cmd.exe`) quickly separates malicious macro execution from benign spreadsheets.
