# AI SOC Triage Report
Generated: 2026-12-18 14:58:16

## Alert 1 - [HIGH] Mini-SIEM
- Time: 2026-12-17 15:07:54
- Detail: Suspicious PowerShell activity: powershell.exe -NoProfile -Command "Invoke-WebRequest -Uri 'http://example.com' -UseBasicParsing"
- MITRE: T1059.001

Priority: P2
Technique: T1059.001 (PowerShell)
Assessment: Likely real threat - requires investigation.
Recommended actions: Inspect PowerShell command line and parent process; isolate host if IEX/EncodedCommand/DownloadString is present.

## Alert 2 - [HIGH] Mini-SIEM
- Time: 2026-12-17 15:22:00
- Detail: Possible brute force: 8 failed logins in last 5 min.
- MITRE: T1110

Priority: P2
Technique: T1110 (Brute Force)
Assessment: Likely real threat - requires investigation.
Recommended actions: Block source IP if threshold reached, check account lockouts and successful logins after failures.

## Alert 3 - [MEDIUM] Mini-SIEM
- Time: 2026-12-17 16:00:00
- Detail: Unusual port connection: 104.29.133.57 on port 19325 | VT: 0 malicious / 0 suspicious / 92 engines
- MITRE: T1046

Priority: P3
Technique: T1046 (Network Service Discovery)
Assessment: Low priority / possibly benign, verify process context.
Recommended actions: Identify initiating process (Sysmon ID 1) and block external IP if unauthorized.

## Alert 4 - [CRITICAL] WebLog Threat Analyzer
- Time: 17/Dec/2026:15:40:00 +0000
- Detail: SQL Injection | IP 127.0.0.1 | GET /login?user=admin' OR '1'='1'--&pass=x
- MITRE: T1190

Priority: P1
Technique: T1190 (Exploit Public-Facing Application)
Assessment: Likely real threat - requires investigation.
Recommended actions: Review WAF/web logs, check HTTP 500 responses, verify parameterized queries.

## Alert 5 - [HIGH] WebLog Threat Analyzer
- Time: 17/Dec/2026:15:40:05 +0000
- Detail: Path Traversal / LFI | IP 127.0.0.1 | GET /../../etc/passwd
- MITRE: T1006

Priority: P2
Technique: T1006 (Path Traversal)
Assessment: Likely real threat - requires investigation.
Recommended actions: Verify file access permissions and validate/sanitize file paths.

## Alert 6 - [HIGH] ML Classifier
- Time: -
- Detail: ML predicted SQL Injection (confidence 0.403) for: GET /product.php?id=1 UNION SELECT username,password FROM users
- MITRE: T1190

Priority: P2
Technique: T1190 (Exploit Public-Facing Application)
Assessment: Likely real threat - requires investigation.
Recommended actions: Review WAF/web logs, check HTTP 500 responses, verify parameterized queries.
