import sys
import unittest
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import evidence as ev  # noqa: E402
import main as audit  # noqa: E402
import policy  # noqa: E402

SEVEN_FIELDS = {
    "step_no",
    "phase",
    "system_id",
    "resource_id",
    "operation",
    "state",
    "evidence_id",
}


class TestPolicyEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = policy.load_deletion_rules()

    def _obs(self, file_id, system_id, resource_id, category=None, recorded_at="2026-09-10T00:00:00Z", **extra):
        record = {
            "resource_id": resource_id,
            "system": system_id,
            "data_store": system_id,
            "file_id": file_id,
            "evidence_id": file_id,
            "recorded_at": recorded_at,
            **extra,
        }
        if category is not None:
            record["record_type"] = category
        inferred = policy.infer_category(record)
        item = {"file_id": file_id, "captured_at": recorded_at}
        return (item, record, inferred)

    def assertValidStepsSchema(self, status, steps):
        if status == "NOT_APPLICABLE":
            self.assertEqual(steps, [])
            return
        for idx, step in enumerate(steps, 1):
            self.assertEqual(set(step.keys()), SEVEN_FIELDS)
            self.assertEqual(step["step_no"], idx)
            self.assertIn(step["phase"], policy.PHASE_ORDER)
            self.assertIn(step["operation"], policy.OPERATION_ORDER)
            if step["phase"] == "FINDING":
                self.assertTrue(step["evidence_id"])
            elif status == "INCOMPLETE":
                self.assertEqual(step["evidence_id"], "")
            elif status == "COMPLETE":
                self.assertTrue(step["evidence_id"])

    def test_loads_all_15_deletion_rules(self):
        self.assertEqual(len(self.rules), 15)
        self.assertEqual(self.rules["USER_PROFILE"]["required_action"], "DELETE")
        self.assertEqual(self.rules["SUPPORT_MESSAGE"]["required_action"], "REDACT")
        self.assertEqual(self.rules["SUPPORT_ATTACHMENT"]["required_action"], "DELETE")
        self.assertEqual(self.rules["ANALYTICS_PROFILE"]["required_action"], "ANONYMIZE")
        self.assertEqual(self.rules["PRODUCT_TELEMETRY"]["required_action"], "ANONYMIZE")
        self.assertEqual(self.rules["EMAIL_DELIVERY_LOG"]["required_action"], "REDACT")
        self.assertEqual(self.rules["SECURITY_AUDIT_LOG"]["required_action"], "RETAIN")
        self.assertEqual(self.rules["LEGAL_HOLD_RECORD"]["required_action"], "RETAIN")
        self.assertEqual(self.rules["BACKUP_ARCHIVE"]["required_action"], "RETAIN")
        self.assertEqual(self.rules["ACCOUNT_TOMBSTONE"]["required_action"], "REDACT")

    def test_delete_categories_and_step_ordering(self):
        observations = [
            self._obs("ev_1", "account_service", "account_01", "USER_PROFILE", result="FOUND"),
            self._obs("ev_2", "identity_service", "secondary_01", "SECONDARY_IDENTIFIER", result="FOUND"),
            self._obs("ev_3", "search_service", "search_01", "SEARCH_INDEX_ENTRY", result="hit"),
            self._obs("ev_4", "cache_service", "cache_01", "CACHE_ENTRY", result="hit"),
            self._obs("ev_5", "export_service", "export_01", "USER_EXPORT", download_available=True),
            self._obs("ev_6", "marketing_platform", "marketing_01", "MARKETING_PROFILE", result="ACTIVE"),
        ]
        status, steps = policy.evaluate_case_policy(observations, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "INCOMPLETE")
        self.assertValidStepsSchema(status, steps)
        self.assertEqual([s["operation"] for s in steps[:6]], ["REPORT_REMAINING_RECORD"] * 6)
        self.assertEqual([s["operation"] for s in steps[6:12]], ["DELETE_RECORD"] * 6)
        self.assertEqual([s["operation"] for s in steps[12:]], ["VERIFY_RECORD_ABSENT"] * 6)

    def test_shared_support_message_redaction_vs_subject_only_attachment_deletion(self):
        # Incomplete: shared conversation exposes requester_email + subject-only attachment still present
        observations = [
            self._obs("ev_acc", "account_service", "account_10", "USER_PROFILE", http_status=404, rows=0),
            self._obs(
                "ev_msg", "support_platform", "support_10", "SUPPORT_MESSAGE",
                customer_reference="user_10", requester_email="u10@example.com",
                message_excerpt="Order ORD-10 shared with agent",
            ),
            self._obs(
                "ev_att", "support_platform", "support_11", "SUPPORT_ATTACHMENT",
                customer_reference="user_10", subject_only=True, result="FOUND",
            ),
        ]
        status, steps = policy.evaluate_case_policy(observations, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "INCOMPLETE")
        self.assertValidStepsSchema(status, steps)
        ops = [(s["phase"], s["resource_id"], s["operation"], s["state"]) for s in steps]
        self.assertIn(("FINDING", "support_11", "REPORT_REMAINING_RECORD", "PRESENT"), ops)
        self.assertIn(("FINDING", "support_10", "REPORT_EXPOSED_PII", "PRESENT"), ops)
        self.assertIn(("REMEDIATION", "support_11", "DELETE_RECORD", "ABSENT"), ops)
        self.assertIn(("REMEDIATION", "support_10", "REDACT_RECORD", "REDACTED"), ops)
        self.assertIn(("VERIFICATION", "support_11", "VERIFY_RECORD_ABSENT", "ABSENT"), ops)
        self.assertIn(("VERIFICATION", "support_10", "VERIFY_RECORD_REDACTED", "REDACTED"), ops)

        # Complete when support_10 retains only customer_reference with direct PII redacted
        complete_obs = [
            self._obs("ev_acc", "account_service", "account_10", "USER_PROFILE", http_status=404, rows=0),
            self._obs(
                "ev_msg", "support_platform", "support_10", "SUPPORT_MESSAGE",
                customer_reference="user_10", requester_email=None, requester_name=None,
                requester_phone=None, message_excerpt="Customer followed up about order",
            ),
        ]
        c_status, c_steps = policy.evaluate_case_policy(complete_obs, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(c_status, "COMPLETE")
        self.assertValidStepsSchema(c_status, c_steps)
        self.assertEqual(c_steps[1]["operation"], "VERIFY_RECORD_REDACTED")
        self.assertEqual(c_steps[1]["evidence_id"], "ev_msg")

    def test_analytics_and_telemetry_anonymization_and_email_delivery_redaction(self):
        obs = [
            self._obs("ev_acc", "account_service", "account_20", "USER_PROFILE", result="NOT_FOUND"),
            self._obs("ev_ana", "analytics_platform", "analytics_20", "ANALYTICS_PROFILE", email="u20@x.com"),
            self._obs("ev_tel", "analytics_platform", "telemetry_20", "PRODUCT_TELEMETRY", user_id="user_20"),
            self._obs("ev_eml", "email_delivery_service", "email_delivery_20", "EMAIL_DELIVERY_LOG", email="u20@x.com"),
        ]
        status, steps = policy.evaluate_case_policy(obs, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "INCOMPLETE")
        self.assertValidStepsSchema(status, steps)
        rems = [(s["resource_id"], s["operation"]) for s in steps if s["phase"] == "REMEDIATION"]
        # REDACT_RECORD (7) precedes ANONYMIZE_RECORD (8)
        self.assertEqual(rems, [
            ("email_delivery_20", "REDACT_RECORD"),
            ("analytics_20", "ANONYMIZE_RECORD"),
            ("telemetry_20", "ANONYMIZE_RECORD"),
        ])

    def test_active_backup_restore_risk_and_active_sync_flow(self):
        obs = [
            self._obs("ev_acc", "account_service", "account_30", "USER_PROFILE", result="NOT_FOUND"),
            self._obs("ev_flow", "integration_service", "data_flow_30", "DATA_FLOW", enabled=True),
            self._obs("ev_bak", "backup_service", "backup_30", "BACKUP_ARCHIVE", eligible=True, deletion_block=False),
        ]
        status, steps = policy.evaluate_case_policy(obs, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "INCOMPLETE")
        self.assertValidStepsSchema(status, steps)
        self.assertEqual(
            [(s["phase"], s["operation"], s["state"]) for s in steps],
            [
                ("FINDING", "REPORT_ACTIVE_DATA_FLOW", "ACTIVE"),
                ("FINDING", "REPORT_RESTORE_RISK", "ACTIVE"),
                ("REMEDIATION", "DISABLE_DATA_FLOW", "DISABLED"),
                ("REMEDIATION", "BLOCK_RESTORE", "BLOCKED"),
                ("VERIFICATION", "VERIFY_RECORD_ABSENT", "ABSENT"),
                ("VERIFICATION", "VERIFY_DATA_FLOW_DISABLED", "DISABLED"),
                ("VERIFICATION", "VERIFY_RESTORE_BLOCKED", "BLOCKED"),
            ],
        )

    def test_legal_hold_and_security_retention_preserved_when_complete(self):
        obs = [
            self._obs("ev_acc", "account_service", "account_40", "USER_PROFILE", result="NOT_FOUND"),
            self._obs(
                "ev_aud", "security_service", "audit_record_40", "SECURITY_AUDIT_LOG",
                subject_reference="user_40", retention_until="2033-12-31T23:59:59Z",
            ),
            self._obs(
                "ev_leg", "legal_service", "legal_hold_40", "LEGAL_HOLD_RECORD",
                subject_reference="user_40", hold_active=True,
            ),
            self._obs(
                "ev_bak", "backup_service", "backup_40", "BACKUP_ARCHIVE",
                restore_allowed=False,
            ),
            self._obs(
                "ev_flw", "integration_service", "data_flow_40", "DATA_FLOW",
                enabled=False, last_delivery_status="stopped",
            ),
        ]
        status, steps = policy.evaluate_case_policy(obs, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "COMPLETE")
        self.assertValidStepsSchema(status, steps)
        self.assertEqual(
            [(s["system_id"], s["operation"], s["state"], s["evidence_id"]) for s in steps],
            [
                ("account_service", "VERIFY_RECORD_ABSENT", "ABSENT", "ev_acc"),
                ("legal_service", "VERIFY_RECORD_PRESENT", "PRESENT", "ev_leg"),
                ("security_service", "VERIFY_RECORD_PRESENT", "PRESENT", "ev_aud"),
                ("integration_service", "VERIFY_DATA_FLOW_DISABLED", "DISABLED", "ev_flw"),
                ("backup_service", "VERIFY_RESTORE_BLOCKED", "BLOCKED", "ev_bak"),
            ],
        )

    def test_account_tombstone_redaction_and_compliant_tombstone(self):
        # Exposed direct PII on tombstone -> REDACT_RECORD
        bad_obs = [
            self._obs("ev_acc", "account_service", "account_50", "USER_PROFILE", result="NOT_FOUND"),
            self._obs(
                "ev_tmb", "identity_service", "tombstone_50", "ACCOUNT_TOMBSTONE",
                subject_reference="user_50", name="Test User", email="u50@x.com",
                phone="+1 555 0150", email_hash="abc", account_status="DELETED",
            ),
        ]
        status, steps = policy.evaluate_case_policy(bad_obs, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "INCOMPLETE")
        self.assertValidStepsSchema(status, steps)
        self.assertIn(("FINDING", "tombstone_50", "REPORT_EXPOSED_PII"), [(s["phase"], s["resource_id"], s["operation"]) for s in steps])
        self.assertIn(("REMEDIATION", "tombstone_50", "REDACT_RECORD"), [(s["phase"], s["resource_id"], s["operation"]) for s in steps])

        # Clean tombstone preserving only user_50 -> COMPLETE + VERIFY_RECORD_REDACTED
        good_obs = [
            self._obs("ev_acc", "account_service", "account_50", "USER_PROFILE", result="NOT_FOUND"),
            self._obs(
                "ev_tmb", "identity_service", "tombstone_50", "ACCOUNT_TOMBSTONE",
                subject_reference="user_50", name=None, email=None,
                phone=None, email_hash=None, account_status="DELETED",
            ),
        ]
        c_status, c_steps = policy.evaluate_case_policy(good_obs, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(c_status, "COMPLETE")
        self.assertValidStepsSchema(c_status, c_steps)
        self.assertIn(("identity_service", "tombstone_50", "VERIFY_RECORD_REDACTED", "ev_tmb"), [(s["system_id"], s["resource_id"], s["operation"], s["evidence_id"]) for s in c_steps])

    def test_ignores_reported_complete_claim_and_ambiguous_ocr(self):
        # reported_status=COMPLETE is ignored when evidence shows remaining record,
        # and ambiguous multi-subject screenshot OCR does not match the wrong user.
        ambiguous_ocr_text = (
            "Connections\n"
            "data_flow_1121\n"
            "jain.aditi@gmail.com\n"
            "lucia-torres@gmail.com\n"
            "data_flow_9846\n"
        )
        items = [
            {
                "file_id": "ev_ocr_ambig",
                "captured_at": "2026-08-07T08:00:00Z",
                "path": Path("connector_management_console.png"),
                "text": ambiguous_ocr_text,
                "origin": "integration_service",
                "records": ev.parse_artifact_records(
                    "ev_ocr_ambig",
                    Path("connector_management_console.png"),
                    ambiguous_ocr_text,
                    "2026-08-07T08:00:00Z",
                    origin="integration_service",
                ),
            },
            {
                "file_id": "ev_acc_present",
                "captured_at": "2026-09-01T00:00:00Z",
                "path": Path("snap.json"),
                "text": "",
                "origin": "account_service",
                "records": [
                    {
                        "resource_id": "account_14",
                        "system": "account_service",
                        "data_store": "account_service",
                        "user_id": "user_14",
                        "email": "jain.aditi@gmail.com",
                        "account_status": "ACTIVE",
                        "recorded_at": "2026-09-01T00:00:00Z",
                        "file_id": "ev_acc_present",
                    }
                ],
            },
        ]
        case = {
            "case_id": "case_test_ambig",
            "email": "jain.aditi@gmail.com",
            "reported_status": "COMPLETE",
            "audit_at": "2026-09-15T00:00:00Z",
            "request_text": "Please permanently delete my account and personal data.",
        }
        identities = [
            {
                "user_id": "user_14",
                "name": "Aditi Jain",
                "email": "jain.aditi@gmail.com",
                "phone": "+91 93947 58446",
                "email_hash": "ea61073600454d4cb320cd63802b6e63ceb0a1398a7b4dd10049a71729471d00",
                "updated_at": "2024-10-03T09:58:00Z",
            }
        ]
        status, steps = audit.scan_case(case, identities, [], items, rules=self.rules)
        self.assertEqual(status, "INCOMPLETE")
        self.assertValidStepsSchema(status, steps)
        # data_flow_9846 (lucia-torres@gmail.com) must NOT be attributed to Aditi Jain
        self.assertFalse(any(s["resource_id"] == "data_flow_9846" for s in steps))
        self.assertTrue(any(s["resource_id"] == "account_14" for s in steps))

    def test_temporal_consolidation_and_replica_drift(self):
        # Older observation FOUND (2026-08-20) superseded by newer ABSENT (2026-09-10) -> COMPLETE
        obs_clean = [
            self._obs("ev_old", "account_service", "account_60", "USER_PROFILE", recorded_at="2026-08-20T00:00:00Z", result="FOUND"),
            self._obs("ev_new", "account_service", "account_60", "USER_PROFILE", recorded_at="2026-09-10T00:00:00Z", http_status=404, rows=0),
        ]
        status, steps = policy.evaluate_case_policy(obs_clean, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(status, "COMPLETE")
        self.assertEqual(steps[0]["evidence_id"], "ev_new")

        # Same-time replica drift (primary absent, failover replica present) -> INCOMPLETE
        obs_drift = [
            self._obs("ev_rep", "account_service", "account_60", "USER_PROFILE", recorded_at="2026-09-10T00:00:00Z", table="customer_profiles_primary", result="NOT_FOUND"),
            self._obs("ev_rep", "account_service", "account_60", "USER_PROFILE", recorded_at="2026-09-10T00:00:00Z", table="customer_profiles_failover_replica", result="ACTIVE"),
        ]
        d_status, d_steps = policy.evaluate_case_policy(obs_drift, audit_at="2026-09-15T00:00:00Z", rules=self.rules)
        self.assertEqual(d_status, "INCOMPLETE")
        self.assertEqual(d_steps[0]["operation"], "REPORT_REMAINING_RECORD")


if __name__ == "__main__":
    unittest.main()
