# AI SOC Triage Agent

An AI-assisted SOC triage tool in Python that combines alerts from Mini-SIEM and WebLog Threat Analyzer, classifies web attacks with Machine Learning (scikit-learn), maps detections to MITRE ATT&CK, assigns priority (P1/P2/P3), and generates a priority-ranked HTML triage report with recommended response actions.

Works online with Google Gemini API (if `GEMINI_API_KEY` is set) and offline with a built-in rule-based fallback.

## Features

- **ML Web Attack Classifier (`ml_classifier.py`)**
    - TF-IDF + Logistic Regression using `scikit-learn`
    - Classifies HTTP requests into: `Normal`, `SQL Injection`, `XSS`, `Path Traversal`, `Command Injection`
    - Saves prediction to `ml_result.json`
- **SOC Triage Agent (`triage_agent.py`)**
    - Reads Mini-SIEM alerts (`sample_soc_alerts.txt`)
    - Reads WebLog Threat Analyzer findings (`sample_findings.json`)
    - Reads ML Classifier prediction (`ml_result.json`)
    - Maps alerts to MITRE ATT&CK techniques
    - Assigns priority: `CRITICAL = P1`, `HIGH = P2`, `MEDIUM = P3`
    - Generates triage summary and recommended actions
    - Outputs `triage_report.html` and `triage_report.md`
- **Gemini API / Offline Fallback**
    - If `GEMINI_API_KEY` is set, uses Gemini for natural-language triage summaries
    - If no API key or offline, automatically uses built-in rule-based triage

## Detection and MITRE Mapping

| Source | Example Alert | Severity | MITRE | Priority |
|---|---|---|---|---|
| Mini-SIEM | Suspicious PowerShell (`Invoke-WebRequest`) | HIGH | T1059.001 | P2 |
| Mini-SIEM | Brute force (8 failed logins) | HIGH | T1110 | P2 |
| Mini-SIEM | Unusual port connection (VT clean) | MEDIUM | T1046 | P3 |
| WebLog Threat Analyzer | SQL Injection (`OR 1=1`) | CRITICAL | T1190 | P1 |
| WebLog Threat Analyzer | Path Traversal (`../../etc/passwd`) | HIGH | T1006 | P2 |
| ML Classifier | Predicted `SQL Injection` | HIGH | T1190 | P2 |

## Usage

1. Install dependency:
    python -m pip install scikit-learn

2. Run ML classifier:
    python ml_classifier.py

3. Run triage agent:
    python triage_agent.py

4. Open the generated HTML report:
    Invoke-Item .\triage_report.html

### Optional: Enable Gemini API
    $env:GEMINI_API_KEY = "YOUR_REAL_GEMINI_KEY"
    python triage_agent.py

If `GEMINI_API_KEY` is not set, the tool works fully offline with rule-based triage.

## Report Preview

<img width="1911" height="942" alt="Capture d&#39;écran 2026-12-18 145833" src="https://github.com/user-attachments/assets/4f24a30f-b3d9-4f12-ae8a-ab62a69b3d47" />

## Files

| File | Purpose |
|---|---|
| `ml_classifier.py` | Trains ML classifier, evaluates test payloads, writes `ml_result.json` |
| `triage_agent.py` | Reads alerts + ML output, assigns priority/MITRE/actions, generates reports |
| `sample_soc_alerts.txt` | Sample Mini-SIEM alerts |
| `sample_findings.json` | Sample WebLog Threat Analyzer findings |
| `ml_result.json` | Generated ML prediction result |
| `triage_report.html` | Generated dark-themed triage report |
| `triage_report.md` | Generated Markdown triage report |

## Related Projects

- [Mini-SIEM for Windows](https://github.com/Abdellahaa2/Mini-SIEM)
- [WebLog Threat Analyzer](https://github.com/Abdellahaa2/WebLog-Threat-Analyzer)
- [Home SOC Lab](https://github.com/Abdellahaa2/Home-SOC-Lab)

## Disclaimer

For authorized defensive analysis, lab, and educational use only.
