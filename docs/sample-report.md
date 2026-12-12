# Detection Report

Generated: 2026-12-12 09:51 UTC
Sources: `sample_logs/auth.log`, `sample_logs/access.log`, `sample_logs/ufw.log`

## Summary

| Severity | Alerts |
|---|---|
| critical | 1 |
| high | 5 |
| medium | 5 |
| **total** | **11** |

## Alerts

| Severity | Rule | Source IP | MITRE | Events | First seen (UTC) | Title |
|---|---|---|---|---|---|---|
| critical | SSH-003 | 203.0.113.50 | T1078 | 1 | 2026-12-11 08:17:10 | Successful SSH login after brute force |
| high | SSH-001 | 203.0.113.50 | T1110.001 | 120 | 2026-12-11 08:14:00 | SSH brute force |
| high | SSH-002 | 203.0.113.50 | T1110.003 | 120 | 2026-12-11 08:14:00 | SSH username enumeration / password spraying |
| high | WEB-001 | 203.0.113.77 | T1190 | 33 | 2026-12-11 09:02:00 | SQL injection attempt |
| high | WEB-003 | 198.51.100.99 | T1190 | 2 | 2026-12-11 14:20:30 | Path traversal attempt |
| high | WEB-006 | 203.0.113.200 | T1499 | 300 | 2026-12-11 16:40:00 | HTTP request flood |
| medium | NET-001 | 203.0.113.50 | T1595.001 | 26 | 2026-12-11 08:05:00 | Port scan |
| medium | WEB-004 | 203.0.113.77 | T1595.002 | 40 | 2026-12-11 09:02:00 | Known scanner / attack tool user-agent |
| medium | WEB-004 | 203.0.113.88 | T1595.002 | 60 | 2026-12-11 11:30:00 | Known scanner / attack tool user-agent |
| medium | WEB-005 | 203.0.113.88 | T1595.003 | 59 | 2026-12-11 11:30:00 | Directory / file brute forcing (404 flood) |
| medium | WEB-002 | 198.51.100.99 | T1190 | 1 | 2026-12-11 14:20:00 | Cross-site scripting (XSS) attempt |

## Activity timeline by source IP

### 203.0.113.50 (multi-stage activity)

- `08:05:00` **NET-001** Port scan - T1595.001 (Reconnaissance), 26 event(s)
- `08:14:00` **SSH-001** SSH brute force - T1110.001 (Credential Access), 120 event(s)
- `08:14:00` **SSH-002** SSH username enumeration / password spraying - T1110.003 (Credential Access), 120 event(s)
- `08:17:10` **SSH-003** Successful SSH login after brute force - T1078 (Initial Access), 1 event(s)

### 203.0.113.77 (multi-stage activity)

- `09:02:00` **WEB-001** SQL injection attempt - T1190 (Initial Access), 33 event(s)
- `09:02:00` **WEB-004** Known scanner / attack tool user-agent - T1595.002 (Reconnaissance), 40 event(s)

### 203.0.113.88

- `11:30:00` **WEB-004** Known scanner / attack tool user-agent - T1595.002 (Reconnaissance), 60 event(s)
- `11:30:00` **WEB-005** Directory / file brute forcing (404 flood) - T1595.003 (Reconnaissance), 59 event(s)

### 198.51.100.99

- `14:20:00` **WEB-002** Cross-site scripting (XSS) attempt - T1190 (Initial Access), 1 event(s)
- `14:20:30` **WEB-003** Path traversal attempt - T1190 (Initial Access), 2 event(s)

### 203.0.113.200

- `16:40:00` **WEB-006** HTTP request flood - T1499 (Impact), 300 event(s)

## MITRE ATT&CK coverage

| Tactic | Technique | Alerts |
|---|---|---|
| Credential Access | T1110.001 Brute Force: Password Guessing | 1 |
| Credential Access | T1110.003 Brute Force: Password Spraying | 1 |
| Impact | T1499 Endpoint Denial of Service | 1 |
| Initial Access | T1078 Valid Accounts | 1 |
| Initial Access | T1190 Exploit Public-Facing Application | 3 |
| Reconnaissance | T1595.001 Active Scanning: Scanning IP Blocks | 1 |
| Reconnaissance | T1595.002 Active Scanning: Vulnerability Scanning | 2 |
| Reconnaissance | T1595.003 Active Scanning: Wordlist Scanning | 1 |

## Alert details

### SSH-003 - Successful SSH login after brute force (203.0.113.50)

- Severity: **critical**
- MITRE: T1078 Valid Accounts (Initial Access)
- Window: 2026-12-11T08:17:10 -> 2026-12-11T08:17:10
- Description: The same source that was brute forcing SSH logged in successfully.
- accounts: `['ubuntu']`
- methods: `['password']`
- failed_attempts_before_success: `120`
- Recommendation: Treat the account as compromised: disable it, kill sessions, rotate credentials and review activity after the login.

### SSH-001 - SSH brute force (203.0.113.50)

- Severity: **high**
- MITRE: T1110.001 Brute Force: Password Guessing (Credential Access)
- Window: 2026-12-11T08:14:00 -> 2026-12-11T08:16:34.700000
- Description: Many failed SSH logins from one source within a short window.
- failed_attempts: `120`
- distinct_users: `13`
- top_targeted_users: `['root', 'support', 'git', 'guest', 'user']`
- window_seconds: `300`
- Recommendation: Block the source IP, enforce key-only auth, deploy fail2ban.

### SSH-002 - SSH username enumeration / password spraying (203.0.113.50)

- Severity: **high**
- MITRE: T1110.003 Brute Force: Password Spraying (Credential Access)
- Window: 2026-12-11T08:14:00 -> 2026-12-11T08:16:34.700000
- Description: One source tried many different usernames within a short window.
- distinct_users_in_window: `5`
- sample_users: `['deploy', 'git', 'root', 'support', 'user']`
- window_seconds: `300`
- Recommendation: Block the source IP and disable password authentication.

### WEB-001 - SQL injection attempt (203.0.113.77)

- Severity: **high**
- MITRE: T1190 Exploit Public-Facing Application (Initial Access)
- Window: 2026-12-11T09:02:00 -> 2026-12-11T09:02:58
- Description: Requests containing SQL injection payloads.
- requests: `33`
- status_codes: `{'403': 6, '500': 14, '200': 13}`
- possible_success: `True`
- samples: `['/products?id=1%3B%20DROP%20TABLE%20users--', '/products?id=1%27%20UNION%20ALL%20SELECT%20username%2Cpassword%20FROM%20users--', '/products?id=1%27%20UNION%20ALL%20SELECT%20username%2Cpassword%20FROM%20users--']`
- Recommendation: Review the targeted endpoints, use parameterized queries, add WAF rules and block the source.

### WEB-003 - Path traversal attempt (198.51.100.99)

- Severity: **high**
- MITRE: T1190 Exploit Public-Facing Application (Initial Access)
- Window: 2026-12-11T14:20:30 -> 2026-12-11T14:21:05
- Description: Requests trying to read files outside the web root.
- requests: `2`
- status_codes: `{'200': 1, '403': 1}`
- possible_success: `True`
- samples: `['/download?file=../../../../etc/passwd', '/download?file=..%2f..%2f..%2fetc%2fshadow']`
- Recommendation: Validate file parameters; check whether any request returned 200.

### WEB-006 - HTTP request flood (203.0.113.200)

- Severity: **high**
- MITRE: T1499 Endpoint Denial of Service (Impact)
- Window: 2026-12-11T16:40:00 -> 2026-12-11T16:40:29
- Description: Abnormally high request rate from a single source.
- total_requests: `300`
- requests_in_window: `100`
- window_seconds: `60`
- Recommendation: Apply rate limiting (limit_req), consider a CDN/WAF, block the source.

### NET-001 - Port scan (203.0.113.50)

- Severity: **medium**
- MITRE: T1595.001 Active Scanning: Scanning IP Blocks (Reconnaissance)
- Window: 2026-12-11T08:05:00 -> 2026-12-11T08:05:20
- Description: One source hit many different closed ports in a short window.
- distinct_ports_in_window: `10`
- sample_ports: `[21, 23, 25, 53, 110, 111, 135, 139, 143, 445]`
- window_seconds: `60`
- Recommendation: Block the source and watch for follow-up attacks from the same IP.

### WEB-004 - Known scanner / attack tool user-agent (203.0.113.77)

- Severity: **medium**
- MITRE: T1595.002 Active Scanning: Vulnerability Scanning (Reconnaissance)
- Window: 2026-12-11T09:02:00 -> 2026-12-11T09:02:58
- Description: User-agent matches a known vulnerability scanner or attack tool.
- requests: `40`
- user_agents: `['sqlmap/1.7.2#stable (https://sqlmap.org)']`
- Recommendation: Block the source unless this is an authorized security test.

### WEB-004 - Known scanner / attack tool user-agent (203.0.113.88)

- Severity: **medium**
- MITRE: T1595.002 Active Scanning: Vulnerability Scanning (Reconnaissance)
- Window: 2026-12-11T11:30:00 -> 2026-12-11T11:30:29
- Description: User-agent matches a known vulnerability scanner or attack tool.
- requests: `60`
- user_agents: `['gobuster/3.6']`
- Recommendation: Block the source unless this is an authorized security test.

### WEB-005 - Directory / file brute forcing (404 flood) (203.0.113.88)

- Severity: **medium**
- MITRE: T1595.003 Active Scanning: Wordlist Scanning (Reconnaissance)
- Window: 2026-12-11T11:30:00 -> 2026-12-11T11:30:29
- Description: A burst of 404 responses to one source, typical of wordlist scanning.
- not_found_responses: `59`
- window_seconds: `60`
- non_404_in_burst: `['403 /server-status']`
- Recommendation: Rate-limit or block the source; check for any 200/403 hits.

### WEB-002 - Cross-site scripting (XSS) attempt (198.51.100.99)

- Severity: **medium**
- MITRE: T1190 Exploit Public-Facing Application (Initial Access)
- Window: 2026-12-11T14:20:00 -> 2026-12-11T14:20:00
- Description: Requests containing XSS payloads.
- requests: `1`
- status_codes: `{'200': 1}`
- possible_success: `True`
- samples: `['/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E']`
- Recommendation: Verify output encoding and Content-Security-Policy on the endpoint.
