# Case 02: SSH Brute Force Attack Followed by Successful Login

| Field | Details |
|-------|---------|
| Platform | LetsDefend |
| Date investigated | 04-12-2026 |
| Alert / rule name | Multiple Failed SSH Logins Followed by Success |
| Severity | High |
| Verdict | **True Positive** |

## 1. Scenario
A SIEM correlation rule triggered on Linux bastion host `srv-bastion-02` (`10.20.4.15`) after a high volume of failed SSH authentication attempts from a single external IP was followed by a successful login to the `deploy` account.

## 2. Tools used
- LetsDefend: Inspected Linux authentication logs and active session telemetry
- AbuseIPDB: Checked external source IP reputation and attack history

## 3. Evidence
`/var/log/auth.log` snippet:
```text
Dec 04 02:11:03 srv-bastion-02 sshd[4102]: Failed password for invalid user admin from 203.0.113.77 port 51422 ssh2
Dec 04 02:11:08 srv-bastion-02 sshd[4105]: Failed password for deploy from 203.0.113.77 port 51430 ssh2
Dec 04 02:14:41 srv-bastion-02 sshd[4290]: Accepted password for deploy from 203.0.113.77 port 52108 ssh2
Dec 04 02:14:42 srv-bastion-02 sshd[4290]: pam_unix(sshd:session): session opened for user deploy(uid=1002)
```

| Indicator | Type | Result |
|-----------|------|--------|
| `203.0.113.77` | IP | 100% abuse confidence; reported for automated SSH brute force |

## 4. Analysis
1. 02:10 UTC - Automated SSH login attempts started against `srv-bastion-02` from `203.0.113.77` targeting `root`, `admin`, and `deploy`.
2. 02:14 UTC - After 140+ failed attempts, `sshd` logged `Accepted password for deploy`.
3. 02:15 UTC - Session opened for `deploy` outside normal business hours and without a corresponding VPN connection.

**Verdict reasoning:** Confirmed **True Positive** due to sustained password guessing from an abusive external IP ending in an interactive session. Authorized administrator access or CI/CD automation was ruled out because the IP is unrecognized, failed logins hit invalid usernames, and no scheduled deployment existed.

## 5. MITRE ATT&CK mapping

| Tactic | Technique | ID |
|--------|-----------|----|
| Credential Access | Brute Force | T1110 |
| Initial Access | Valid Accounts | T1078 |

## 6. Verdict and recommendation
**Verdict:** True Positive - External attacker brute-forced the `deploy` account and established an unauthorized SSH session.

**Recommended actions:**
- Terminate active SSH sessions for `deploy`, disable password authentication on `srv-bastion-02`, and block `203.0.113.77` at the firewall.
- Rotate `deploy` credentials and SSH keys, and audit recent shell history and `authorized_keys` for unauthorized changes.
- Enforce key-based SSH authentication only, restrict SSH ingress to VPN/allowlisted IPs, and enable `fail2ban` rate limiting.

## 7. Lessons learned
Exposing password-based SSH directly to the internet leaves service accounts vulnerable; brute-force alerts ending in a success require immediate session containment.
