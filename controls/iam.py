from engine.models import Finding
from engine.compliance import mappings


def scan(environment):
    findings = []

    account = environment.get("account", {})
    iam = environment.get("iam", {})

    if account.get("root_access_keys", False):
        findings.append(Finding(
            id="CS-IAM-001",
            title="Root account access key detected",
            severity="HIGH",
            category="Identity & Access Management",
            service="IAM",
            resource="root-account",
            observation="The root account has an active access key.",
            impact="Compromise could provide unrestricted cloud access.",
            recommendation="Remove root access keys and use controlled IAM roles.",
            evidence={"root_access_keys": True},
            compliance=mappings("CS-IAM-001"),
            exposure="CROSS_ACCOUNT",
        ))

    if not account.get("root_mfa_enabled", False):
        findings.append(Finding(
            id="CS-IAM-002",
            title="Root MFA disabled",
            severity="HIGH",
            category="Authentication",
            service="IAM",
            resource="root-account",
            observation="The root account is not protected by MFA.",
            impact="Credential compromise could result in privileged access.",
            recommendation="Enable MFA for the root account.",
            evidence={"root_mfa_enabled": False},
            compliance=mappings("CS-IAM-002"),
        ))

    users_without_mfa = int(iam.get("users_without_mfa", 0))

    if users_without_mfa > 0:
        findings.append(Finding(
            id="CS-IAM-003",
            title="IAM users without MFA",
            severity="MEDIUM",
            category="Authentication",
            service="IAM",
            resource="iam-users",
            observation=f"{users_without_mfa} IAM users do not use MFA.",
            impact="Password compromise may allow unauthorized access.",
            recommendation="Require MFA for interactive IAM users.",
            evidence={"users_without_mfa": users_without_mfa},
            compliance=mappings("CS-IAM-003"),
        ))

    unused_keys = int(iam.get("unused_access_keys", 0))

    if unused_keys > 0:
        findings.append(Finding(
            id="CS-IAM-004",
            title="Unused access keys detected",
            severity="MEDIUM",
            category="Credential Management",
            service="IAM",
            resource="iam-access-keys",
            observation=f"{unused_keys} unused access keys were detected.",
            impact="Dormant credentials increase the attack surface.",
            recommendation="Disable and remove unused access keys.",
            evidence={"unused_access_keys": unused_keys},
            compliance=mappings("CS-IAM-004"),
        ))

    admins = int(iam.get("administrative_users", 0))

    if admins > 1:
        findings.append(Finding(
            id="CS-IAM-005",
            title="Excessive permanent administrators",
            severity="MEDIUM",
            category="Least Privilege",
            service="IAM",
            resource="iam-users",
            observation=f"{admins} permanent administrative users exist.",
            impact="Excessive privileges increase compromise impact.",
            recommendation="Reduce permanent administrators and use roles.",
            evidence={"administrative_users": admins},
            compliance=mappings("CS-IAM-005"),
        ))

    policy = iam.get("password_policy", {})
    minimum = int(policy.get("minimum_length", 0))

    if minimum < 12:
        findings.append(Finding(
            id="CS-IAM-006",
            title="Weak password minimum length",
            severity="MEDIUM",
            category="Authentication",
            service="IAM",
            resource="account-password-policy",
            observation=f"Minimum password length is {minimum}.",
            impact="Short passwords are more susceptible to guessing.",
            recommendation="Require passwords of at least 12 characters.",
            evidence={"minimum_length": minimum},
            compliance=mappings("CS-IAM-006"),
        ))

    if not policy.get("require_symbols", False):
        findings.append(Finding(
            id="CS-IAM-007",
            title="Password policy lacks symbol requirement",
            severity="LOW",
            category="Authentication",
            service="IAM",
            resource="account-password-policy",
            observation="The password policy does not require symbols.",
            impact="Reduced complexity can weaken password resistance.",
            recommendation="Require appropriate password complexity.",
            evidence={"require_symbols": False},
            compliance=mappings("CS-IAM-007"),
        ))

    return findings
