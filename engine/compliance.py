COMPLIANCE = {
    "CS-IAM-001": [
        "CIS AWS Foundations - Root account protection",
        "NIST CSF - Identity Management",
    ],

    "CS-IAM-002": [
        "CIS AWS Foundations - Root MFA",
        "NIST CSF - Authentication",
    ],

    "CS-IAM-003": [
        "CIS AWS Foundations - MFA",
        "NIST CSF - Authentication",
    ],

    "CS-IAM-004": [
        "CIS AWS Foundations - Access key management",
        "NIST CSF - Identity Management",
    ],

    "CS-IAM-005": [
        "CIS AWS Foundations - Least privilege",
        "NIST CSF - Access Control",
    ],

    "CS-IAM-006": [
        "CIS AWS Foundations - Password policy",
        "NIST CSF - Authentication",
    ],

    "CS-IAM-007": [
        "CIS AWS Foundations - Password policy",
        "NIST CSF - Authentication",
    ],

    "CS-S3-001": [
        "CIS AWS Foundations - S3 public access",
        "NIST CSF - Data Security",
    ],

    "CS-S3-002": [
        "CIS AWS Foundations - S3 encryption",
        "NIST CSF - Data Security",
    ],

    "CS-S3-003": [
        "AWS Security Best Practices - S3 versioning",
        "NIST CSF - Data Resilience",
    ],

    "CS-NET-001": [
        "CIS AWS Foundations - Restricted SSH",
        "NIST CSF - Network Security",
    ],

    "CS-NET-002": [
        "CIS AWS Foundations - Restricted RDP",
        "NIST CSF - Network Security",
    ],

    "CS-NET-003": [
        "AWS Security Best Practices - Encrypted transport",
        "NIST CSF - Data Security",
    ],

    "CS-RDS-001": [
        "AWS Security Best Practices - RDS public access",
        "NIST CSF - Network Security",
    ],

    "CS-RDS-002": [
        "AWS Security Best Practices - RDS encryption",
        "NIST CSF - Data Security",
    ],

    "CS-RDS-003": [
        "AWS Security Best Practices - Database backups",
        "NIST CSF - Recovery",
    ],

    "CS-EBS-001": [
        "AWS Security Best Practices - EBS encryption",
        "NIST CSF - Data Security",
    ],

    "CS-LOG-001": [
        "CIS AWS Foundations - CloudTrail",
        "NIST CSF - Security Monitoring",
    ],

    "CS-LOG-002": [
        "CIS AWS Foundations - Multi-region CloudTrail",
        "NIST CSF - Security Monitoring",
    ],

    "CS-LOG-003": [
        "AWS Security Best Practices - VPC Flow Logs",
        "NIST CSF - Continuous Monitoring",
    ],

    "CS-DET-001": [
        "AWS Security Best Practices - GuardDuty",
        "NIST CSF - Threat Detection",
    ],
}


def mappings(control_id):
    return list(
        COMPLIANCE.get(control_id, [])
    )
