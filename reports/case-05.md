# Case 05: Credential Harvesting Phishing Email with Spoofed Login Page

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 11-12-2026 |
| Alert / rule name | Phishing Email - Credential Harvesting Link |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
An alert fired when sales user `r.gomez@corp.local` on `WS-SLS-022` clicked an urgent "SSO Password Expiry" link in an inbound email and visited a spoofed corporate login page.

## 2. Tools used
- LetsDefend: Checked email logs, proxy URL history, and identity sign-in logs
- MXToolbox: Inspected email headers and authentication results
- URLScan.io: Safely rendered and inspected the phishing landing page

## 3. Evidence
Email header snippet:
```text
From: IT Helpdesk <support@corp-sso-verify.example>
Return-Path: <mailer@promo-sender.example>
Received: from promo-sender.example (198.51.100.88) by mx.corp.local
Authentication-Results: mx.corp.local; spf=fail; dkim=none; dmarc=fail
```

Web proxy log:
```text
Dec 11 11:04:19 user=r.gomez src=10.20.12.31 method=GET url=https://sso-login-verify.example/auth status=200
Dec 11 11:05:02 user=r.gomez src=10.20.12.31 method=POST url=https://sso-login-verify.example/submit status=302
```

| Indicator | Type | Result |
|-----------|------|--------|
| `198.51.100.88` | IP | Reported for bulk phishing distribution |
| `https://sso-login-verify.example/auth` | URL | URLScan showed cloned corporate SSO login form |

## 4. Analysis
1. 11:01 UTC - Email delivered to `r.gomez@corp.local` spoofing IT Helpdesk with failed SPF and DMARC checks.
2. 11:04 UTC - Proxy logs confirmed `r.gomez` accessed `https://sso-login-verify.example/auth`.
3. 11:05 UTC - HTTP `POST` request to `/submit` indicated credentials were likely submitted; URLScan confirmed a fake login portal.
4. 11:10 UTC - Identity logs checked; no unauthorized external sign-ins observed yet.

**Verdict reasoning:** Confirmed **True Positive** based on header spoofing, a cloned SSO login page confirmed via URLScan, and a `POST` submission from the user's workstation. Legitimate IT communication was ruled out because internal notifications originate from `corp.local` with passing DKIM/DMARC and never host login forms on external domains.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Initial Access | Phishing | T1566 |
| Initial Access | Valid Accounts | T1078 |

## 6. Verdict and recommendation
**Verdict:** True Positive - User interacted with a credential-harvesting phishing site spoofing the corporate SSO portal.

**Recommended actions:**
- Revoke active SSO sessions for `r.gomez` and block `sso-login-verify.example` and `198.51.100.88` at the proxy and email gateway.
- Force an immediate password reset for `r.gomez`, verify MFA device registrations, and purge the phishing email from all inboxes.
- Enforce phishing-resistant MFA (FIDO2) and add warning banners on external emails claiming to be IT support.

## 7. Lessons learned
Proxy `GET` and `POST` logs paired with URLScan screenshots quickly reveal whether a user merely clicked a phishing link or actually submitted credentials.
