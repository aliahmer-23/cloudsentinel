from engine.models import Finding
from engine.compliance import mappings


def scan(environment):
    findings = []

    for bucket in environment.get("s3", []):
        name = str(bucket.get("name", "unknown-bucket"))

        if not bucket.get("public_access_block", False):
            findings.append(Finding(
                id="CS-S3-001",
                title="S3 public access protection disabled",
                severity="HIGH",
                category="Data Protection",
                service="S3",
                resource=name,
                observation=f"Bucket '{name}' does not block public access.",
                impact="Stored data could be unintentionally exposed.",
                recommendation="Enable S3 Block Public Access.",
                evidence={"public_access_block": False},
                compliance=mappings("CS-S3-001"),
                exposure="PUBLIC",
            ))

        if not bucket.get("encryption", False):
            findings.append(Finding(
                id="CS-S3-002",
                title="S3 encryption disabled",
                severity="MEDIUM",
                category="Data Protection",
                service="S3",
                resource=name,
                observation=f"Bucket '{name}' is not encrypted.",
                impact="Stored data may lack expected protection at rest.",
                recommendation="Enable server-side encryption.",
                evidence={"encryption": False},
                compliance=mappings("CS-S3-002"),
            ))

        if not bucket.get("versioning", False):
            findings.append(Finding(
                id="CS-S3-003",
                title="S3 versioning disabled",
                severity="LOW",
                category="Resilience",
                service="S3",
                resource=name,
                observation=f"Bucket '{name}' does not use versioning.",
                impact="Recovery from deletion or modification may be harder.",
                recommendation="Enable S3 versioning.",
                evidence={"versioning": False},
                compliance=mappings("CS-S3-003"),
            ))

    return findings
