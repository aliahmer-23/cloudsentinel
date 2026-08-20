from engine.models import Finding
from engine.compliance import mappings


def scan(environment):
    findings = []

    logging = environment.get("logging", {})
    detection = environment.get("detection", {})

    if not logging.get("cloudtrail_enabled", False):
        findings.append(Finding(
            id="CS-LOG-001",
            title="CloudTrail disabled",
            severity="HIGH",
            category="Logging & Monitoring",
            service="CloudTrail",
            resource="account",
            observation="CloudTrail logging is disabled.",
            impact="Security activity may be difficult to investigate.",
            recommendation="Enable CloudTrail.",
            evidence={"cloudtrail_enabled": False},
            compliance=mappings("CS-LOG-001"),
        ))

    elif not logging.get("cloudtrail_multi_region", False):
        findings.append(Finding(
            id="CS-LOG-002",
            title="CloudTrail is not multi-region",
            severity="MEDIUM",
            category="Logging & Monitoring",
            service="CloudTrail",
            resource="account",
            observation="CloudTrail does not cover all regions.",
            impact="Activity in other regions may not be captured.",
            recommendation="Configure a multi-region trail.",
            evidence={"cloudtrail_multi_region": False},
            compliance=mappings("CS-LOG-002"),
        ))

    if not logging.get("vpc_flow_logs_enabled", False):
        findings.append(Finding(
            id="CS-LOG-003",
            title="VPC Flow Logs disabled",
            severity="MEDIUM",
            category="Logging & Monitoring",
            service="VPC",
            resource="account",
            observation="VPC Flow Logs are disabled.",
            impact="Network activity has reduced visibility.",
            recommendation="Enable VPC Flow Logs for relevant VPCs.",
            evidence={"vpc_flow_logs_enabled": False},
            compliance=mappings("CS-LOG-003"),
        ))

    if not detection.get("guardduty_enabled", False):
        findings.append(Finding(
            id="CS-DET-001",
            title="GuardDuty disabled",
            severity="HIGH",
            category="Threat Detection",
            service="GuardDuty",
            resource="account",
            observation="GuardDuty threat detection is disabled.",
            impact="Suspicious cloud activity may go undetected.",
            recommendation="Enable GuardDuty in relevant regions.",
            evidence={"guardduty_enabled": False},
            compliance=mappings("CS-DET-001"),
        ))

    return findings
