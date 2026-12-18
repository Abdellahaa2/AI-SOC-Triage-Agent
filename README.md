\# AI SOC Triage Agent



An AI-assisted SOC triage tool in Python that combines alerts from Mini-SIEM and WebLog Threat Analyzer, classifies web attacks with Machine Learning (scikit-learn), maps detections to MITRE ATT\&CK, assigns priority (P1/P2/P3), and generates a priority-ranked HTML triage report with recommended response actions.



Works online with Google Gemini API (if `GEMINI\_API\_KEY` is set) and offline with a built-in rule-based fallback.



\## Features



\- \*\*ML Web Attack Classifier (`ml\_classifier.py`)\*\*

&#x20; - TF-IDF + Logistic Regression using `scikit-learn`

&#x20; - Classifies HTTP requests into: `Normal`, `SQL Injection`, `XSS`, `Path Traversal`, `Command Injection`

&#x20; - Saves prediction to `ml\_result.json`

\- \*\*SOC Triage Agent (`triage\_agent.py`)\*\*

&#x20; - Reads Mini-SIEM alerts (`sample\_soc\_alerts.txt`)

&#x20; - Reads WebLog Threat Analyzer findings (`sample\_findings.json`)

&#x20; - Reads ML Classifier prediction (`ml\_result.json`)

&#x20; - Maps alerts to MITRE ATT\&CK techniques

&#x20; - Assigns priority: `CRITICAL = P1`, `HIGH = P2`, `MEDIUM = P3`

&#x20; - Generates triage summary and recommended actions

&#x20; - Outputs `triage\_report.html` and `triage\_report.md`

\- \*\*Gemini API / Offline Fallback\*\*

&#x20; - If `GEMINI\_API\_KEY` is set, uses Gemini for natural-language triage summaries

&#x20; - If no API key or offline, automatically uses built-in rule-based triage



\## Detection and MITRE Mapping



| Source | Example Alert | Severity | MITRE | Priority |

|---|---|---|---|---|

| Mini-SIEM | Suspicious PowerShell (`Invoke-WebRequest`) | HIGH | T1059.001 | P2 |

| Mini-SIEM | Brute force (8 failed logins) | HIGH | T1110 | P2 |

| Mini-SIEM | Unusual port connection (VT clean) | MEDIUM | T1046 | P3 |

| WebLog Threat Analyzer | SQL Injection (`OR 1=1`) | CRITICAL | T1190 | P1 |

| WebLog Threat Analyzer | Path Traversal (`../../etc/passwd`) | HIGH | T1006 | P2 |

| ML Classifier | Predicted `SQL Injection` | HIGH | T1190 | P2 |



\## Usage



1\. Install dependency:

&#x20;  ```powershell

&#x20;  python -m pip install scikit-learn

