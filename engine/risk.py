SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}


EXPOSURE_MULTIPLIERS = {
    "INTERNET": 1.50,
    "PUBLIC": 1.50,
    "CROSS_ACCOUNT": 1.25,
    "INTERNAL": 1.00,
    "PRIVATE": 0.85,
}


def finding_score(finding):
    if hasattr(finding, "severity"):
        severity = finding.severity
        exposure = finding.exposure
    else:
        severity = finding.get(
            "severity",
            "INFO",
        )
        exposure = finding.get(
            "exposure",
            "INTERNAL",
        )

    severity = str(severity).upper()
    exposure = str(exposure).upper()

    base = SEVERITY_WEIGHTS.get(
        severity,
        0,
    )

    multiplier = EXPOSURE_MULTIPLIERS.get(
        exposure,
        1.0,
    )

    return round(
        base * multiplier,
        2,
    )


def calculate_risk(findings):
    counts = {
        severity.lower(): 0
        for severity in SEVERITY_WEIGHTS
    }

    raw_score = 0.0

    for finding in findings:
        if hasattr(finding, "severity"):
            severity = finding.severity
        else:
            severity = finding.get(
                "severity",
                "INFO",
            )

        severity = str(severity).upper()

        if severity in SEVERITY_WEIGHTS:
            counts[severity.lower()] += 1

        raw_score += finding_score(
            finding
        )

    score = min(
        round(raw_score),
        100,
    )

    if score == 0:
        rating = "PASS"
    elif score < 25:
        rating = "LOW"
    elif score < 50:
        rating = "MEDIUM"
    elif score < 75:
        rating = "HIGH"
    else:
        rating = "CRITICAL"

    return {
        "risk_score": score,
        "raw_score": round(
            raw_score,
            2,
        ),
        "overall": rating,
        "total": len(findings),
        **counts,
    }
