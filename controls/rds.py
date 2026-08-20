from engine.models import Finding
from engine.compliance import mappings


def scan(environment):
    findings = []

    for database in environment.get("rds", []):
        resource = str(database.get("id", "unknown-database"))

        if database.get("publicly_accessible", False):
            findings.append(Finding(
                id="CS-RDS-001",
                title="RDS instance publicly accessible",
                severity="HIGH",
                category="Database Security",
                service="RDS",
                resource=resource,
                observation="The database is configured for public accessibility.",
                impact="Database services may be exposed to internet threats.",
                recommendation="Disable public accessibility and use private networking.",
                evidence={"publicly_accessible": True},
                compliance=mappings("CS-RDS-001"),
                exposure="INTERNET",
            ))

        if not database.get("storage_encrypted", False):
            findings.append(Finding(
                id="CS-RDS-002",
                title="RDS storage encryption disabled",
                severity="MEDIUM",
                category="Data Protection",
                service="RDS",
                resource=resource,
                observation="Database storage encryption is disabled.",
                impact="Database data may lack expected protection at rest.",
                recommendation="Enable encrypted database storage.",
                evidence={"storage_encrypted": False},
                compliance=mappings("CS-RDS-002"),
            ))

        if int(database.get("backup_retention_days", 0)) <= 0:
            findings.append(Finding(
                id="CS-RDS-003",
                title="RDS automated backups disabled",
                severity="MEDIUM",
                category="Resilience",
                service="RDS",
                resource=resource,
                observation="Automated database backup retention is disabled.",
                impact="Recovery options may be limited after data loss.",
                recommendation="Configure an appropriate backup retention period.",
                evidence={"backup_retention_days": 0},
                compliance=mappings("CS-RDS-003"),
            ))

    return findings
