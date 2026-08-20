import copy
import json
import unittest
from pathlib import Path

import cloudsentinel

from engine.risk import calculate_risk
from engine.remediation import simulate_remediation


CONFIG = Path(__file__).resolve().parent.parent / "aws_environment.json"


class TestCloudSentinelV2(unittest.TestCase):

    def setUp(self):
        with CONFIG.open("r", encoding="utf-8") as file:
            self.environment = json.load(file)

    def findings(self):
        return cloudsentinel.analyze(self.environment)

    def finding_ids(self):
        return {
            finding.id
            for finding in self.findings()
        }

    # --------------------------------------------------------
    # Core engine
    # --------------------------------------------------------

    def test_analysis_generates_findings(self):
        findings = self.findings()

        self.assertGreater(
            len(findings),
            0,
        )

    def test_expected_demo_finding_count(self):
        self.assertEqual(
            len(self.findings()),
            20,
        )

    def test_all_findings_have_ids(self):
        for finding in self.findings():
            self.assertTrue(finding.id)

    def test_all_findings_have_severity(self):
        valid = {
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "INFO",
        }

        for finding in self.findings():
            self.assertIn(
                finding.severity,
                valid,
            )

    # --------------------------------------------------------
    # IAM
    # --------------------------------------------------------

    def test_root_access_key_detected(self):
        self.assertIn(
            "CS-IAM-001",
            self.finding_ids(),
        )

    def test_root_mfa_detected(self):
        self.assertIn(
            "CS-IAM-002",
            self.finding_ids(),
        )

    def test_iam_user_mfa_detected(self):
        self.assertIn(
            "CS-IAM-003",
            self.finding_ids(),
        )

    def test_unused_access_keys_detected(self):
        self.assertIn(
            "CS-IAM-004",
            self.finding_ids(),
        )

    def test_excess_admin_users_detected(self):
        self.assertIn(
            "CS-IAM-005",
            self.finding_ids(),
        )

    def test_weak_password_length_detected(self):
        self.assertIn(
            "CS-IAM-006",
            self.finding_ids(),
        )

    def test_password_symbol_requirement_detected(self):
        self.assertIn(
            "CS-IAM-007",
            self.finding_ids(),
        )

    # --------------------------------------------------------
    # S3
    # --------------------------------------------------------

    def test_public_s3_detected(self):
        self.assertIn(
            "CS-S3-001",
            self.finding_ids(),
        )

    def test_s3_encryption_detected(self):
        self.assertIn(
            "CS-S3-002",
            self.finding_ids(),
        )

    def test_s3_versioning_detected(self):
        self.assertIn(
            "CS-S3-003",
            self.finding_ids(),
        )

    # --------------------------------------------------------
    # Network
    # --------------------------------------------------------

    def test_ssh_exposure_detected(self):
        self.assertIn(
            "CS-NET-001",
            self.finding_ids(),
        )

    def test_rdp_exposure_detected(self):
        self.assertIn(
            "CS-NET-002",
            self.finding_ids(),
        )

    def test_http_exposure_detected(self):
        self.assertIn(
            "CS-NET-003",
            self.finding_ids(),
        )

    # --------------------------------------------------------
    # RDS
    # --------------------------------------------------------

    def test_public_rds_detected(self):
        self.assertIn(
            "CS-RDS-001",
            self.finding_ids(),
        )

    def test_rds_encryption_detected(self):
        self.assertIn(
            "CS-RDS-002",
            self.finding_ids(),
        )

    def test_rds_backup_detected(self):
        self.assertIn(
            "CS-RDS-003",
            self.finding_ids(),
        )

    # --------------------------------------------------------
    # EBS
    # --------------------------------------------------------

    def test_ebs_encryption_detected(self):
        self.assertIn(
            "CS-EBS-001",
            self.finding_ids(),
        )

    # --------------------------------------------------------
    # Monitoring / detection
    # --------------------------------------------------------

    def test_cloudtrail_disabled_detected(self):
        self.assertIn(
            "CS-LOG-001",
            self.finding_ids(),
        )

    def test_vpc_flow_logs_detected(self):
        self.assertIn(
            "CS-LOG-003",
            self.finding_ids(),
        )

    def test_guardduty_detected(self):
        self.assertIn(
            "CS-DET-001",
            self.finding_ids(),
        )

    # --------------------------------------------------------
    # Risk engine
    # --------------------------------------------------------

    def test_risk_score_is_valid(self):
        summary = calculate_risk(
            self.findings()
        )

        self.assertGreaterEqual(
            summary["risk_score"],
            0,
        )

        self.assertLessEqual(
            summary["risk_score"],
            100,
        )

    def test_demo_environment_is_critical(self):
        summary = calculate_risk(
            self.findings()
        )

        self.assertEqual(
            summary["risk_score"],
            100,
        )

        self.assertEqual(
            summary["overall"],
            "CRITICAL",
        )

    def test_raw_contextual_score(self):
        summary = calculate_risk(
            self.findings()
        )

        self.assertAlmostEqual(
            summary["raw_score"],
            154.5,
        )

    def test_zero_findings_is_pass(self):
        summary = calculate_risk([])

        self.assertEqual(
            summary["risk_score"],
            0,
        )

        self.assertEqual(
            summary["overall"],
            "PASS",
        )

    # --------------------------------------------------------
    # Remediation
    # --------------------------------------------------------

    def test_remediation_does_not_modify_original(self):
        original = copy.deepcopy(
            self.environment
        )

        simulate_remediation(
            self.environment
        )

        self.assertEqual(
            self.environment,
            original,
        )

    def test_remediation_reduces_findings(self):
        before = self.findings()

        remediated, _ = simulate_remediation(
            self.environment
        )

        after = cloudsentinel.analyze(
            remediated
        )

        self.assertLess(
            len(after),
            len(before),
        )

    def test_remediation_reaches_zero_findings(self):
        remediated, actions = (
            simulate_remediation(
                self.environment
            )
        )

        after = cloudsentinel.analyze(
            remediated
        )

        self.assertEqual(
            len(after),
            0,
        )

        self.assertEqual(
            len(actions),
            20,
        )

    def test_remediation_reaches_pass(self):
        remediated, _ = simulate_remediation(
            self.environment
        )

        findings = cloudsentinel.analyze(
            remediated
        )

        summary = calculate_risk(
            findings
        )

        self.assertEqual(
            summary["risk_score"],
            0,
        )

        self.assertEqual(
            summary["overall"],
            "PASS",
        )

    def test_remediation_reduces_risk(self):
        before = calculate_risk(
            self.findings()
        )

        remediated, _ = simulate_remediation(
            self.environment
        )

        after = calculate_risk(
            cloudsentinel.analyze(
                remediated
            )
        )

        self.assertLess(
            after["risk_score"],
            before["risk_score"],
        )

    # --------------------------------------------------------
    # Serialization / reporting interface
    # --------------------------------------------------------

    def test_findings_are_serializable(self):
        serialized = (
            cloudsentinel.serialize_findings(
                self.findings()
            )
        )

        self.assertEqual(
            len(serialized),
            20,
        )

        self.assertIsInstance(
            serialized[0],
            dict,
        )

        self.assertIn(
            "id",
            serialized[0],
        )

    def test_compliance_mappings_present(self):
        findings = self.findings()

        mapped = [
            finding
            for finding in findings
            if finding.compliance
        ]

        self.assertGreater(
            len(mapped),
            0,
        )


if __name__ == "__main__":
    unittest.main()
