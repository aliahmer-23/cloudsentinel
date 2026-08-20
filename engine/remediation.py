import copy


def simulate_remediation(environment):
    """
    Return a remediated deep copy of the supplied environment.

    This is a LOCAL simulation only. It does not call AWS APIs or
    modify real cloud resources.
    """

    remediated = copy.deepcopy(environment)
    actions = []

    # --------------------------------------------------------
    # Account / root protections
    # --------------------------------------------------------

    account = remediated.setdefault("account", {})

    if account.get("root_access_keys", False):
        account["root_access_keys"] = False
        actions.append("CS-IAM-001")

    if not account.get("root_mfa_enabled", False):
        account["root_mfa_enabled"] = True
        actions.append("CS-IAM-002")

    # --------------------------------------------------------
    # IAM
    # --------------------------------------------------------

    iam = remediated.setdefault("iam", {})

    if int(iam.get("users_without_mfa", 0)) > 0:
        iam["users_without_mfa"] = 0
        actions.append("CS-IAM-003")

    if int(iam.get("unused_access_keys", 0)) > 0:
        iam["unused_access_keys"] = 0
        actions.append("CS-IAM-004")

    if int(iam.get("administrative_users", 0)) > 1:
        iam["administrative_users"] = 1
        actions.append("CS-IAM-005")

    policy = iam.setdefault("password_policy", {})

    if int(policy.get("minimum_length", 0)) < 12:
        policy["minimum_length"] = 14
        actions.append("CS-IAM-006")

    if not policy.get("require_symbols", False):
        policy["require_symbols"] = True
        actions.append("CS-IAM-007")

    # --------------------------------------------------------
    # S3
    # --------------------------------------------------------

    for bucket in remediated.get("s3", []):
        name = str(bucket.get("name", "unknown-bucket"))

        if not bucket.get("public_access_block", False):
            bucket["public_access_block"] = True
            actions.append(f"CS-S3-001:{name}")

        if not bucket.get("encryption", False):
            bucket["encryption"] = True
            actions.append(f"CS-S3-002:{name}")

        if not bucket.get("versioning", False):
            bucket["versioning"] = True
            actions.append(f"CS-S3-003:{name}")

    # --------------------------------------------------------
    # Security Groups
    # --------------------------------------------------------

    for group in remediated.get("security_groups", []):
        group_id = str(group.get("id", "unknown-security-group"))

        for rule in group.get("rules", []):
            source = str(rule.get("source", ""))
            port = int(rule.get("port", 0))

            if source != "0.0.0.0/0":
                continue

            if port == 22:
                rule["source"] = "10.0.0.0/8"
                actions.append(f"CS-NET-001:{group_id}")

            elif port == 3389:
                rule["source"] = "10.0.0.0/8"
                actions.append(f"CS-NET-002:{group_id}")

            elif port == 80:
                # In the mock model we remove unnecessary public HTTP
                # exposure by restricting it to the private network.
                rule["source"] = "10.0.0.0/8"
                actions.append(f"CS-NET-003:{group_id}")

    # --------------------------------------------------------
    # RDS
    # --------------------------------------------------------

    for database in remediated.get("rds", []):
        database_id = str(
            database.get("id", "unknown-database")
        )

        if database.get("publicly_accessible", False):
            database["publicly_accessible"] = False
            actions.append(f"CS-RDS-001:{database_id}")

        if not database.get("storage_encrypted", False):
            database["storage_encrypted"] = True
            actions.append(f"CS-RDS-002:{database_id}")

        if int(database.get("backup_retention_days", 0)) <= 0:
            database["backup_retention_days"] = 7
            actions.append(f"CS-RDS-003:{database_id}")

    # --------------------------------------------------------
    # EBS
    # --------------------------------------------------------

    for volume in remediated.get("ebs", []):
        volume_id = str(
            volume.get("id", "unknown-volume")
        )

        if not volume.get("encrypted", False):
            volume["encrypted"] = True
            actions.append(f"CS-EBS-001:{volume_id}")

    # --------------------------------------------------------
    # Logging
    # --------------------------------------------------------

    logging = remediated.setdefault("logging", {})

    if not logging.get("cloudtrail_enabled", False):
        logging["cloudtrail_enabled"] = True
        actions.append("CS-LOG-001")

    if not logging.get("cloudtrail_multi_region", False):
        logging["cloudtrail_multi_region"] = True

        # CS-LOG-002 only becomes independently observable when
        # CloudTrail is enabled, but remediation establishes the
        # secure target configuration regardless.

    if not logging.get("vpc_flow_logs_enabled", False):
        logging["vpc_flow_logs_enabled"] = True
        actions.append("CS-LOG-003")

    # --------------------------------------------------------
    # Threat detection
    # --------------------------------------------------------

    detection = remediated.setdefault("detection", {})

    if not detection.get("guardduty_enabled", False):
        detection["guardduty_enabled"] = True
        actions.append("CS-DET-001")

    return remediated, actions
