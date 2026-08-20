#!/usr/bin/env python3

import argparse
import html
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from controls import iam, s3, network, rds, ebs, monitoring
from engine.risk import calculate_risk
from engine.remediation import simulate_remediation


VERSION = "2.0.0"
SCHEMA_VERSION = "2.0"
REPORT_DIR = Path("reports")

CONTROL_MODULES = (
    iam,
    s3,
    network,
    rds,
    ebs,
    monitoring,
)


# ============================================================
# Configuration
# ============================================================

def load_environment(filename):
    path = Path(filename)

    if not path.exists():
        raise FileNotFoundError(
            f"Configuration not found: {path.name}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    required = (
        "account",
        "iam",
        "s3",
        "security_groups",
        "logging",
    )

    missing = [
        key
        for key in required
        if key not in data
    ]

    if missing:
        raise ValueError(
            "Missing required configuration sections: "
            + ", ".join(missing)
        )

    return data


# ============================================================
# Modular Assessment Engine
# ============================================================

def analyze(environment):
    findings = []

    for module in CONTROL_MODULES:
        findings.extend(
            module.scan(environment)
        )

    return findings


def serialize_findings(findings):
    serialized = []

    for finding in findings:
        if hasattr(finding, "to_dict"):
            serialized.append(
                finding.to_dict()
            )
        elif isinstance(finding, dict):
            serialized.append(
                dict(finding)
            )
        else:
            raise TypeError(
                "Unsupported finding object: "
                f"{type(finding).__name__}"
            )

    return serialized


# ============================================================
# Reporting
# ============================================================

def create_report(
    config_name,
    findings,
    summary,
    started,
    completed,
):
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "CloudSentinel",
        "version": VERSION,
        "scan_id": str(uuid.uuid4()),
        "mode": "LOCAL_MOCK_AWS",
        "source": Path(config_name).name,
        "started_at": started,
        "completed_at": completed,
        "cloud_access": {
            "aws_account_required": False,
            "aws_credentials_required": False,
            "aws_api_access": False,
            "cloud_resources_accessed": False,
            "cloud_charges_generated": False,
        },
        "engine": {
            "architecture": "MODULAR",
            "risk_model": "CONTEXTUAL_EXPOSURE_WEIGHTED",
            "control_modules": [
                "IAM",
                "S3",
                "EC2_SECURITY_GROUPS",
                "RDS",
                "EBS",
                "MONITORING",
            ],
        },
        "summary": summary,
        "findings": serialize_findings(
            findings
        ),
    }


def write_reports(report):
    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    short_id = report["scan_id"][:8]

    json_path = (
        REPORT_DIR
        / f"cloudsentinel_{stamp}_{short_id}.json"
    )

    html_path = (
        REPORT_DIR
        / f"cloudsentinel_{stamp}_{short_id}.html"
    )

    json_path.write_text(
        json.dumps(
            report,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    rows = []

    for item in report["findings"]:
        evidence = html.escape(
            json.dumps(
                item.get("evidence", {}),
                ensure_ascii=False,
            )
        )

        compliance = "<br>".join(
            html.escape(str(value))
            for value in item.get(
                "compliance",
                [],
            )
        )

        rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('id', '')))}</td>"
            f"<td><strong>{html.escape(str(item.get('severity', '')))}</strong></td>"
            f"<td>{html.escape(str(item.get('service', '')))}</td>"
            f"<td>{html.escape(str(item.get('resource', '')))}</td>"
            f"<td>{html.escape(str(item.get('exposure', '')))}</td>"
            f"<td>{html.escape(str(item.get('title', '')))}</td>"
            f"<td>{html.escape(str(item.get('observation', '')))}</td>"
            f"<td>{evidence}</td>"
            f"<td>{compliance}</td>"
            f"<td>{html.escape(str(item.get('recommendation', '')))}</td>"
            "</tr>"
        )

    if not rows:
        rows.append(
            '<tr><td colspan="10">'
            'No active security findings detected.'
            '</td></tr>'
        )

    summary = report["summary"]

    remediation_html = ""

    remediation = report.get(
        "remediation"
    )

    before_summary = report.get(
        "before_summary",
        {},
    )

    # --------------------------------------------------------
    # Executive summary presentation
    # --------------------------------------------------------

    if remediation:
        display_summary = before_summary
        initial_findings_data = report.get(
            "before_findings",
            [],
        )
        findings_heading = "Initial Security Findings"
    else:
        display_summary = summary
        initial_findings_data = report.get(
            "findings",
            [],
        )
        findings_heading = "Security Findings"

    initial_rows = []

    for item in initial_findings_data:
        evidence = html.escape(
            json.dumps(
                item.get("evidence", {}),
                ensure_ascii=False,
            )
        )

        compliance = "<br>".join(
            html.escape(str(value))
            for value in item.get(
                "compliance",
                [],
            )
        )

        initial_rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('id', '')))}</td>"
            f"<td><strong>{html.escape(str(item.get('severity', '')))}</strong></td>"
            f"<td>{html.escape(str(item.get('service', '')))}</td>"
            f"<td>{html.escape(str(item.get('resource', '')))}</td>"
            f"<td>{html.escape(str(item.get('exposure', '')))}</td>"
            f"<td>{html.escape(str(item.get('title', '')))}</td>"
            f"<td>{html.escape(str(item.get('observation', '')))}</td>"
            f"<td>{evidence}</td>"
            f"<td>{compliance}</td>"
            f"<td>{html.escape(str(item.get('recommendation', '')))}</td>"
            "</tr>"
        )

    if not initial_rows:
        initial_rows.append(
            '<tr><td colspan="10">'
            'No active security findings detected.'
            '</td></tr>'
        )

    if remediation:
        fixed_items = "".join(
            "<li>"
            + html.escape(str(item))
            + "</li>"
            for item in remediation.get(
                "fixed_findings",
                [],
            )
        )

        remediation_html = f"""
<section>

<h2>Remediation Simulation</h2>

<div class="cards">

<div class="card">
Initial Risk
<strong>
{before_summary.get('risk_score', 'N/A')}/100
</strong>
<span>
{html.escape(str(before_summary.get('overall', 'N/A')))}
</span>
</div>

<div class="card">
Initial Raw Risk
<strong>
{before_summary.get('raw_score', 'N/A')}
</strong>
</div>

<div class="card">
Residual Risk
<strong>
{summary.get('risk_score', 'N/A')}/100
</strong>
<span>
{html.escape(str(summary.get('overall', 'N/A')))}
</span>
</div>

<div class="card">
Initial Findings
<strong>
{remediation.get('before_findings', 'N/A')}
</strong>
</div>

<div class="card">
Simulated Fixes
<strong>
{remediation.get('total_fixed', 'N/A')}
</strong>
</div>

<div class="card">
Remaining Findings
<strong>
{remediation.get('after_findings', 'N/A')}
</strong>
</div>

</div>

<p>
CloudSentinel identified
<strong>
{remediation.get('before_findings', 'N/A')}
</strong>
security findings and calculated an
exposure-weighted raw risk score of
<strong>
{before_summary.get('raw_score', 'N/A')}
</strong>.
The displayed risk score is capped at 100.
After
<strong>
{remediation.get('total_fixed', 'N/A')}
</strong>
simulated remediation actions, the environment
was reassessed at
<strong>
{summary.get('risk_score', 'N/A')}/100
{html.escape(str(summary.get('overall', 'N/A')))}
</strong>.
</p>

<h3>Simulated Remediation Actions</h3>

<ul>
{fixed_items}
</ul>

</section>
"""

    page = f"""<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>CloudSentinel Security Assessment</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    font-family:
        -apple-system,
        BlinkMacSystemFont,
        "Segoe UI",
        sans-serif;

    margin: 0;
    background: #eef2f7;
    color: #1f2937;
}}

.container {{
    max-width: 1600px;
    margin: 35px auto;
    padding: 0 20px;
}}

header,
section {{
    background: white;
    padding: 28px;
    border-radius: 14px;
    margin-bottom: 22px;
    box-shadow:
        0 2px 10px rgba(0,0,0,.06);
}}

header {{
    background: #111827;
    color: white;
}}

.subtitle {{
    color: #cbd5e1;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(
            auto-fit,
            minmax(150px, 1fr)
        );
    gap: 14px;
    margin-top: 24px;
}}

.card {{
    border: 1px solid #d1d5db;
    padding: 16px;
    border-radius: 10px;
}}

header .card {{
    background: #1f2937;
    border: 0;
}}

.card strong {{
    display: block;
    font-size: 26px;
    margin-top: 6px;
}}

.card span {{
    display: block;
    margin-top: 4px;
}}

.table-wrapper {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 18px;
}}

th,
td {{
    border-bottom:
        1px solid #e5e7eb;
    padding: 10px;
    text-align: left;
    vertical-align: top;
}}

th {{
    background: #f8fafc;
}}

.small {{
    color: #64748b;
}}

code {{
    background: #f3f4f6;
    padding: 2px 5px;
    border-radius: 4px;
}}

</style>

</head>

<body>

<div class="container">

<header>

<h1>
CloudSentinel Security Assessment
</h1>

<p class="subtitle">
Zero-Cost AWS Security Posture Scanner
v{VERSION}
</p>

<p>
<strong>Scan ID:</strong>
{html.escape(report['scan_id'])}
<br>
<strong>Source:</strong>
{html.escape(report['source'])}
<br>
<strong>Architecture:</strong>
Modular Security Control Engine
<br>
<strong>Risk Model:</strong>
Contextual Exposure-Weighted
</p>

<div class="cards">

<div class="card">
Initial Risk
<strong>
{display_summary['risk_score']}/100
</strong>
<span>
{html.escape(str(display_summary['overall']))}
</span>
</div>

<div class="card">
Initial Raw Risk
<strong>
{display_summary['raw_score']}
</strong>
</div>

<div class="card">
Initial Findings
<strong>
{display_summary['total']}
</strong>
</div>

<div class="card">
High
<strong>
{display_summary['high']}
</strong>
</div>

<div class="card">
Medium
<strong>
{display_summary['medium']}
</strong>
</div>

<div class="card">
Low
<strong>
{display_summary['low']}
</strong>
</div>

<div class="card">
Residual Risk
<strong>
{summary['risk_score']}/100
</strong>
<span>
{html.escape(str(summary['overall']))}
</span>
</div>

<div class="card">
Remaining Findings
<strong>
{summary['total']}
</strong>
</div>

</div>

</header>


<section>

<h2>{findings_heading}</h2>

<div class="table-wrapper">

<table>

<thead>

<tr>
<th>ID</th>
<th>Severity</th>
<th>Service</th>
<th>Resource</th>
<th>Exposure</th>
<th>Finding</th>
<th>Observation</th>
<th>Evidence</th>
<th>Compliance</th>
<th>Recommendation</th>
</tr>

</thead>

<tbody>
{''.join(initial_rows)}
</tbody>

</table>

</div>

</section>


{remediation_html}


<section>

<h2>Risk Methodology</h2>

<p>
CloudSentinel v2 uses severity weights combined
with contextual exposure multipliers.
</p>

<p>
<strong>Severity weights:</strong>
CRITICAL 25,
HIGH 10,
MEDIUM 5,
LOW 2,
INFO 0.
</p>

<p>
<strong>Exposure multipliers:</strong>
INTERNET/PUBLIC 1.50,
CROSS_ACCOUNT 1.25,
INTERNAL 1.00,
PRIVATE 0.85.
</p>

<p>
The raw contextual score remains available for
analysis while the displayed risk score is capped
at 100.
</p>

</section>


<section>

<h2>Compliance Mapping</h2>

<p>
Findings include mappings to applicable CIS AWS
Foundations, AWS Security Best Practices, and
NIST Cybersecurity Framework control areas.
</p>

</section>


<section>

<h2>Assessment Scope</h2>

<p>
This assessment was generated entirely from local
mock AWS configuration data.
</p>

<p>
No AWS account, AWS credentials, AWS API calls,
real cloud resources, or cloud charges were used.
</p>

<p class="small">
CloudSentinel remediation is a simulation and does
not modify real AWS infrastructure.
</p>

</section>

</div>

</body>

</html>
"""

    html_path.write_text(
        page,
        encoding="utf-8",
    )

    return json_path, html_path


# ============================================================
# Terminal Presentation
# ============================================================

def print_summary(summary):
    print("\nSECURITY SUMMARY")
    print("-" * 60)

    print(
        f"Risk score:       "
        f"{summary['risk_score']}/100"
    )

    print(
        f"Raw risk score:   "
        f"{summary['raw_score']}"
    )

    print(
        f"Critical:         "
        f"{summary['critical']}"
    )

    print(
        f"High:             "
        f"{summary['high']}"
    )

    print(
        f"Medium:           "
        f"{summary['medium']}"
    )

    print(
        f"Low:              "
        f"{summary['low']}"
    )

    print(
        f"Info:             "
        f"{summary['info']}"
    )

    print(
        f"Total findings:   "
        f"{summary['total']}"
    )

    print(
        f"Overall risk:     "
        f"{summary['overall']}"
    )


# ============================================================
# Main
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "CloudSentinel v2.0 - "
            "Modular Zero-Cost AWS Security "
            "Posture Scanner"
        )
    )

    parser.add_argument(
        "--config",
        default="aws_environment.json",
        help="Local mock AWS JSON configuration",
    )

    parser.add_argument(
        "--remediate",
        action="store_true",
        help=(
            "Simulate remediation locally "
            "and reassess"
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"CloudSentinel {VERSION}",
    )

    args = parser.parse_args()

    print(
        f"\nCloudSentinel v{VERSION}"
    )

    print(
        "Modular Zero-Cost AWS Security "
        "Posture Scanner"
    )

    print("-" * 60)

    print(
        "[+] Architecture: MODULAR"
    )

    print(
        "[+] Risk engine: "
        "CONTEXTUAL EXPOSURE-WEIGHTED"
    )

    print(
        "[+] AWS credentials: NOT REQUIRED"
    )

    print(
        "[+] AWS API access: DISABLED"
    )

    print(
        "[+] Cloud resources accessed: NO"
    )

    print(
        "[+] Cloud charges generated: NO"
    )

    started = datetime.now(
        timezone.utc
    ).isoformat()

    try:
        environment = load_environment(
            args.config
        )

        findings = analyze(
            environment
        )

    except (
        OSError,
        ValueError,
        TypeError,
        json.JSONDecodeError,
    ) as exc:

        print(
            f"[-] Assessment failed: {exc}"
        )

        return 1

    initial_findings = list(
        findings
    )

    initial_summary = calculate_risk(
        initial_findings
    )

    summary = dict(
        initial_summary
    )

    remediation = None

    print_summary(
        initial_summary
    )

    if args.remediate:
        print(
            "\n[+] Starting LOCAL "
            "remediation simulation..."
        )

        remediated_environment, fixed = (
            simulate_remediation(
                environment
            )
        )

        residual_findings = analyze(
            remediated_environment
        )

        residual_summary = calculate_risk(
            residual_findings
        )

        remediation = {
            "simulated": True,
            "fixed_findings": fixed,
            "total_fixed": len(fixed),
            "before_risk_score":
                initial_summary["risk_score"],
            "before_raw_score":
                initial_summary["raw_score"],
            "after_risk_score":
                residual_summary["risk_score"],
            "after_raw_score":
                residual_summary["raw_score"],
            "risk_reduction": (
                initial_summary["risk_score"]
                - residual_summary["risk_score"]
            ),
            "before_findings":
                len(initial_findings),
            "after_findings":
                len(residual_findings),
        }

        print("\nREASSESSMENT")
        print("-" * 60)

        print(
            "Before risk:      "
            f"{initial_summary['risk_score']}/100"
        )

        print(
            "Before raw risk:  "
            f"{initial_summary['raw_score']}"
        )

        print(
            "After risk:       "
            f"{residual_summary['risk_score']}/100"
        )

        print(
            "After raw risk:   "
            f"{residual_summary['raw_score']}"
        )

        print(
            "Risk reduction:   "
            f"{remediation['risk_reduction']} points"
        )

        print(
            "Before findings:  "
            f"{len(initial_findings)}"
        )

        print(
            "Simulated fixes:  "
            f"{len(fixed)}"
        )

        print(
            "After findings:   "
            f"{len(residual_findings)}"
        )

        print(
            "Final risk:       "
            f"{residual_summary['overall']}"
        )

        findings = residual_findings
        summary = residual_summary

    completed = datetime.now(
        timezone.utc
    ).isoformat()

    report = create_report(
        args.config,
        findings,
        summary,
        started,
        completed,
    )

    if args.remediate:
        report["before_summary"] = (
            initial_summary
        )

        report["before_findings"] = (
            serialize_findings(
                initial_findings
            )
        )

        report["remediation"] = remediation

    json_path, html_path = (
        write_reports(report)
    )

    print(
        f"\n[+] JSON report: {json_path}"
    )

    print(
        f"[+] HTML report: {html_path}"
    )

    print(
        "[+] Assessment completed.\n"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
