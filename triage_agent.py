#!/usr/bin/env python3
"""
AI SOC Triage Agent
Reads alerts from Mini-SIEM, WebLog Threat Analyzer, and ML classifier,
maps MITRE ATT&CK, assigns priority, and writes triage_report.html + triage_report.md.
Uses Gemini API if GEMINI_API_KEY is set; otherwise uses offline rule fallback.
"""

import os
import re
import json
import urllib.request
from datetime import datetime

SOC_ALERTS_PATH = "sample_soc_alerts.txt"
FINDINGS_PATH = "sample_findings.json"
ML_RESULT_PATH = "ml_result.json"

MITRE_MAP = {
    "brute force": ("T1110", "Brute Force", "Block source IP if threshold reached, check account lockouts and successful logins after failures."),
    "powershell": ("T1059.001", "PowerShell", "Inspect PowerShell command line and parent process; isolate host if IEX/EncodedCommand/DownloadString is present."),
    "unusual port": ("T1046", "Network Service Discovery", "Identify initiating process (Sysmon ID 1) and block external IP if unauthorized."),
    "sql injection": ("T1190", "Exploit Public-Facing Application", "Review WAF/web logs, check HTTP 500 responses, verify parameterized queries."),
    "command injection": ("T1059", "Command and Scripting Interpreter", "Inspect web server process tree and remove any web shell."),
    "xss": ("T1059.007", "JavaScript / XSS", "Check reflected/stored output and ensure proper output encoding."),
    "path traversal": ("T1006", "Path Traversal", "Verify file access permissions and validate/sanitize file paths."),
    "scanner": ("T1595", "Active Scanning", "Rate-limit or block scanner IP/User-Agent and watch for follow-up exploitation."),
    "sensitive file": ("T1595", "Active Scanning", "Ensure sensitive files (.env, .git, backups) are not exposed in web root."),
}


def read_soc_alerts(path):
    alerts = []
    if not os.path.isfile(path):
        return alerts
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = re.match(r"^\[(.*?)\]\s+\[(.*?)\]\s+(.*)$", line)
            if m:
                alerts.append({
                    "source": "Mini-SIEM",
                    "time": m.group(1),
                    "severity": m.group(2),
                    "detail": m.group(3),
                    "mitre": "UNKNOWN",
                    "action": "Manual review required."
                })
    return alerts


def read_weblog_findings(path):
    items = []
    if not os.path.isfile(path):
        return items
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                for row in data:
                    items.append({
                        "source": "WebLog Threat Analyzer",
                        "time": row.get("time", "-"),
                        "severity": row.get("severity", "MEDIUM"),
                        "detail": f"{row.get('category')} | IP {row.get('ip')} | {row.get('method')} {row.get('path')}",
                        "mitre": row.get("mitre", "T1190"),
                        "action": "Review web server log context and WAF rules."
                    })
    except Exception:
        pass
    return items


def read_ml_result(path):
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            ml = json.load(f)
        return [{
            "source": "ML Classifier",
            "time": "-",
            "severity": "HIGH",
            "detail": f"ML predicted {ml.get('predicted_label')} (confidence {ml.get('confidence')}) for: {ml.get('sample_request')}",
            "mitre": "T1190",
            "action": "Confirm ML prediction with rule-based analyzer and inspect payload."
        }]
    except Exception:
        return []


def enrich_item(item):
    text = item["detail"].lower()
    for key, (mitre, technique, action) in MITRE_MAP.items():
        if key in text:
            item["mitre"] = mitre
            item["technique"] = technique
            item["action"] = action
            break
    else:
        item["technique"] = "Unclassified"
    return item


def call_gemini(api_key, incident_text):
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={api_key}"
    prompt = (
        "You are a Tier-1 SOC analyst. Summarize this security alert in 4 short lines:\n"
        "1) What happened (plain English)\n"
        "2) Likely false positive or real threat\n"
        "3) Priority (P1/P2/P3)\n"
        "4) Top 3 recommended actions\n\n"
        f"Alert:\n{incident_text}"
    )
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception as e:
        return f"[Gemini API unavailable: {e}] Falling back to rule-based triage."


def rule_based_triage(item):
    sev = item.get("severity", "MEDIUM").upper()
    priority = {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3"}.get(sev, "P3")
    assessment = "Likely real threat - requires investigation."
    if "0 malicious" in item["detail"].lower() or sev == "MEDIUM":
        assessment = "Low priority / possibly benign, verify process context."
    return (
        f"Priority: {priority}\n"
        f"Technique: {item.get('mitre')} ({item.get('technique')})\n"
        f"Assessment: {assessment}\n"
        f"Recommended actions: {item.get('action')}"
    )


def generate_reports(items):
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    enriched = [enrich_item(i) for i in items]

    md_lines = [
        "# AI SOC Triage Report",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        ""
    ]
    rows_html = ""

    for idx, item in enumerate(enriched, 1):
        incident_text = f"Source: {item['source']}\nSeverity: {item['severity']}\nDetail: {item['detail']}\nMITRE: {item['mitre']}"
        summary = call_gemini(gemini_key, incident_text) if gemini_key else rule_based_triage(item)

        md_lines += [
            f"## Alert {idx} - [{item['severity']}] {item['source']}",
            f"- Time: {item['time']}",
            f"- Detail: {item['detail']}",
            f"- MITRE: {item['mitre']}",
            "",
            summary,
            ""
        ]

        cls = item["severity"].lower()
        summary_html = summary.replace("\n", "<br>")
        rows_html += (
            f"<tr><td class='tag-{cls}'>{item['severity']}</td>"
            f"<td>{item['source']}</td><td>{item['detail']}</td>"
            f"<td>{item['mitre']}</td><td>{summary_html}</td></tr>\n"
        )

    with open("triage_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AI SOC Triage Report</title>
<style>
body {{ font-family: Segoe UI, sans-serif; background:#0d1117; color:#c9d1d9; padding:30px; }}
h1 {{ color:#58a6ff; }}
table {{ width:100%; border-collapse:collapse; background:#161b22; }}
th {{ background:#21262d; color:#58a6ff; padding:12px; text-align:left; }}
td {{ padding:10px; border-top:1px solid #30363d; font-size:13px; vertical-align:top; }}
.tag-critical {{ color:#ff7b72; font-weight:bold; }}
.tag-high {{ color:#ffa657; font-weight:bold; }}
.tag-medium {{ color:#e3b341; font-weight:bold; }}
</style>
</head>
<body>
<h1>AI SOC Triage Report</h1>
<p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<table>
<tr><th>Severity</th><th>Source</th><th>Alert</th><th>MITRE</th><th>Triage Summary & Actions</th></tr>
{rows_html}
</table>
</body>
</html>"""

    with open("triage_report.html", "w", encoding="utf-8") as f:
        f.write(html)

    print("[+] Saved triage_report.md and triage_report.html")


if __name__ == "__main__":
    items = read_soc_alerts(SOC_ALERTS_PATH)
    items += read_weblog_findings(FINDINGS_PATH)
    items += read_ml_result(ML_RESULT_PATH)

    if not items:
        print("[!] No alerts found. Create sample_soc_alerts.txt and sample_findings.json first.")
    else:
        generate_reports(items)
