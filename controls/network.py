from engine.models import Finding
from engine.compliance import mappings


def scan(environment):
    findings = []

    for group in environment.get("security_groups", []):
        resource = str(group.get("id", "unknown-security-group"))

        for rule in group.get("rules", []):
            source = str(rule.get("source", ""))
            port = int(rule.get("port", 0))

            if source != "0.0.0.0/0":
                continue

            if port == 22:
                findings.append(Finding(
                    id="CS-NET-001",
                    title="SSH exposed to the internet",
                    severity="HIGH",
                    category="Network Security",
                    service="EC2 Security Groups",
                    resource=resource,
                    observation="TCP/22 accepts traffic from 0.0.0.0/0.",
                    impact="Administrative access is publicly exposed.",
                    recommendation="Restrict SSH to approved networks.",
                    evidence={"port": 22, "source": source},
                    compliance=mappings("CS-NET-001"),
                    exposure="INTERNET",
                ))

            elif port == 3389:
                findings.append(Finding(
                    id="CS-NET-002",
                    title="RDP exposed to the internet",
                    severity="HIGH",
                    category="Network Security",
                    service="EC2 Security Groups",
                    resource=resource,
                    observation="TCP/3389 accepts traffic from 0.0.0.0/0.",
                    impact="Remote administration is publicly exposed.",
                    recommendation="Restrict RDP to approved networks.",
                    evidence={"port": 3389, "source": source},
                    compliance=mappings("CS-NET-002"),
                    exposure="INTERNET",
                ))

            elif port == 80:
                findings.append(Finding(
                    id="CS-NET-003",
                    title="Unencrypted HTTP exposed",
                    severity="LOW",
                    category="Network Security",
                    service="EC2 Security Groups",
                    resource=resource,
                    observation="TCP/80 is publicly reachable.",
                    impact="Application traffic may be transmitted unencrypted.",
                    recommendation="Prefer HTTPS and redirect HTTP traffic.",
                    evidence={"port": 80, "source": source},
                    compliance=mappings("CS-NET-003"),
                    exposure="INTERNET",
                ))

    return findings
