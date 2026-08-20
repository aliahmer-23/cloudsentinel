from engine.models import Finding
from engine.compliance import mappings


def scan(environment):
    findings = []

    for volume in environment.get("ebs", []):
        resource = str(volume.get("id", "unknown-volume"))

        if not volume.get("encrypted", False):
            findings.append(Finding(
                id="CS-EBS-001",
                title="EBS volume encryption disabled",
                severity="MEDIUM",
                category="Data Protection",
                service="EBS",
                resource=resource,
                observation="The EBS volume is not encrypted.",
                impact="Stored data may lack expected encryption at rest.",
                recommendation="Use encrypted EBS volumes.",
                evidence={"encrypted": False},
                compliance=mappings("CS-EBS-001"),
            ))

    return findings
