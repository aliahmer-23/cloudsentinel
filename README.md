# CloudSentinel

**Modular Zero-Cost AWS Security Posture Scanner**

CloudSentinel is a Python-based cloud security portfolio project that analyzes simulated AWS configuration data, detects security misconfigurations, calculates contextual risk, maps findings to security frameworks, simulates remediation, and reassesses the environment.

CloudSentinel v2.0.0 uses a modular security-control architecture and an exposure-weighted risk model while operating entirely from local mock AWS data.

> No AWS account, AWS credentials, AWS API calls, real cloud resources, or cloud charges are required.

---

## Highlights

- Modular Python security-control architecture
- 20 AWS security findings in the included intentionally insecure demonstration environment
- Contextual exposure-weighted risk scoring
- IAM security assessment
- Amazon S3 security assessment
- EC2 Security Group exposure analysis
- Amazon RDS security assessment
- Amazon EBS encryption assessment
- CloudTrail monitoring checks
- VPC Flow Logs checks
- GuardDuty detection checks
- CIS AWS Foundations mappings
- AWS security best-practice mappings
- NIST Cybersecurity Framework mappings
- Local remediation simulation
- Automatic post-remediation reassessment
- JSON and HTML security reports
- Sanitized sample assessment reports
- 35 automated regression tests
- Zero-cost local operation

---

## Architecture

CloudSentinel separates security controls, risk calculation, compliance mapping, remediation, and reporting into independent modules.

```text
CloudSentinel
│
├── cloudsentinel.py
│
├── controls/
│   ├── iam.py
│   ├── s3.py
│   ├── network.py
│   ├── rds.py
│   ├── ebs.py
│   └── monitoring.py
│
├── engine/
│   ├── models.py
│   ├── risk.py
│   ├── remediation.py
│   └── compliance.py
│
├── reporting/
│   └── reports.py
│
├── tests/
│   └── test_cloudsentinel.py
│
├── docs/
│   ├── sample-report.html
│   └── sample-report.json
│
└── aws_environment.json
```

### Security Control Layer

The `controls/` modules analyze individual AWS security domains and return structured security findings.

### Risk Engine

The risk engine combines finding severity with contextual exposure.

### Compliance Engine

Findings include mappings to applicable CIS AWS Foundations, AWS security best practices, and NIST Cybersecurity Framework areas.

### Remediation Engine

CloudSentinel creates a copy of the simulated AWS environment, applies simulated remediation actions, and reassesses the resulting configuration.

The original input environment is not modified.

### Reporting Engine

Assessment results can be exported as structured JSON and HTML reports.

---

## Security Coverage

### IAM

CloudSentinel detects conditions including:

- Root account access keys
- Root MFA disabled
- IAM users without MFA
- Unused access keys
- Excessive permanent administrators
- Weak minimum password length
- Missing password symbol requirements

### Amazon S3

Checks include:

- Public access protection
- Server-side encryption
- Versioning

### EC2 Security Groups

Checks include:

- SSH exposed to the internet
- RDP exposed to the internet
- Public unencrypted HTTP exposure

### Amazon RDS

Checks include:

- Public database accessibility
- Storage encryption
- Automated backup retention

### Amazon EBS

Checks include:

- Volume encryption

### Logging and Threat Detection

Checks include:

- CloudTrail
- VPC Flow Logs
- GuardDuty

---

## Contextual Risk Model

CloudSentinel v2 uses severity weights combined with contextual exposure multipliers.

### Severity Weights

| Severity | Weight |
| --- | ---: |
| Critical | 25 |
| High | 10 |
| Medium | 5 |
| Low | 2 |
| Info | 0 |

### Exposure Multipliers

| Exposure | Multiplier |
| --- | ---: |
| Internet / Public | 1.50 |
| Cross Account | 1.25 |
| Internal | 1.00 |
| Private | 0.85 |

Conceptually:

```text
Finding Risk = Severity Weight × Exposure Multiplier
```

Individual finding scores are combined into a raw contextual risk score.

The displayed assessment risk is capped at `100/100`, while the uncapped raw score remains available for analysis.

---

## Demonstration Assessment

The included intentionally insecure mock AWS environment produces:

```text
Initial findings:   20
High:               8
Medium:             9
Low:                3

Raw risk:           154.5
Displayed risk:     100/100
Overall:            CRITICAL
```

After local remediation simulation:

```text
Simulated fixes:    20
Remaining findings: 0
Residual risk:      0/100
Final status:       PASS
```

This demonstrates the complete assessment workflow:

```text
Mock AWS Configuration
          ↓
    Security Controls
          ↓
       Findings
          ↓
 Contextual Risk Analysis
          ↓
   Compliance Mapping
          ↓
Remediation Simulation
          ↓
      Reassessment
          ↓
   JSON / HTML Reports
```

---

## Example Finding

```text
Control:        CS-NET-001
Severity:       HIGH
Service:        EC2 Security Groups
Resource:       sg-web
Exposure:       INTERNET

Finding:
SSH exposed to the internet

Observation:
TCP/22 accepts traffic from 0.0.0.0/0.

Recommendation:
Restrict SSH to approved networks.
```

---

## Running CloudSentinel

CloudSentinel requires Python 3.

### Run an Assessment

```bash
python3 cloudsentinel.py --config aws_environment.json
```

### Run with Remediation Simulation

```bash
python3 cloudsentinel.py \
  --config aws_environment.json \
  --remediate
```

### Check the Version

```bash
python3 cloudsentinel.py --version
```

---

## Automated Tests

Run the complete test suite with:

```bash
python3 -m unittest discover -s tests -v
```

CloudSentinel v2.0.0 currently contains **35 automated tests** covering:

- Security-control detection
- IAM findings
- S3 findings
- Network exposure findings
- RDS findings
- EBS findings
- Monitoring and threat-detection findings
- Contextual risk calculation
- Finding serialization
- Compliance mappings
- Remediation behavior
- Post-remediation reassessment
- Preservation of the original input environment

Expected result:

```text
Ran 35 tests

OK
```

---

## Reports

CloudSentinel generates:

- JSON assessment reports
- HTML assessment reports

Generated runtime reports are excluded from Git.

Sanitized portfolio examples are provided in:

```text
docs/sample-report.json
docs/sample-report.html
```

The sample HTML report presents the initial security posture, detailed findings, contextual risk, simulated remediation actions, and residual security posture.

---

## Example Assessment Result

```text
CloudSentinel v2.0.0
Modular Zero-Cost AWS Security Posture Scanner

SECURITY SUMMARY
------------------------------------------------------------
Risk score:       100/100
Raw risk score:   154.5
High:             8
Medium:           9
Low:              3
Total findings:   20
Overall risk:     CRITICAL

REASSESSMENT
------------------------------------------------------------
Before risk:      100/100
Before raw risk:  154.5
After risk:       0/100
After raw risk:   0.0
Risk reduction:   100 points
Before findings:  20
Simulated fixes:  20
After findings:   0
Final risk:       PASS
```

---

## Privacy and Safety

CloudSentinel v2.0.0 operates entirely on local mock configuration data.

It does not require or use:

- AWS credentials
- AWS access keys
- AWS API access
- Real AWS resources
- Paid cloud infrastructure

The included remediation functionality is a **simulation** and does not modify real AWS infrastructure.

The public sample reports are generated from synthetic configuration data and are intended for demonstration and portfolio purposes.

---

## Project Scope

CloudSentinel is an educational and portfolio cloud-security engineering project.

Version 2.0.0 demonstrates:

- Python security engineering
- Modular software architecture
- Cloud security control development
- AWS security concepts
- Contextual risk modeling
- Compliance mapping
- Automated testing
- Remediation workflows
- Security reporting

CloudSentinel v2.0.0 should not be represented as a replacement for AWS-native security services or as a production cloud security posture management platform.

A future version could optionally introduce read-only AWS API collection while retaining the zero-cost local simulation mode.

---

## Version

**CloudSentinel v2.0.0**

Modular Zero-Cost AWS Security Posture Scanner
