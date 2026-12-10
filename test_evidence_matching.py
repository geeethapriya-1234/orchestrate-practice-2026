import json
import sys
import unittest
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import evidence as ev  # noqa: E402
import main as audit  # noqa: E402


class TestEvidenceParsingAndMatching(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = audit.read_csv(audit.DATA / "user_identities.csv")
        cls.history = audit.read_csv(audit.DATA / "user_audit_log.csv")
        cls.manifest = audit.read_csv(audit.DATA / "evidence_files.csv")
        requests = audit.read_csv(audit.DATA / "deletion_requests.csv")
        cls.case_100 = next(r for r in requests if r["case_id"] == "case_100")
        # Full non-OCR index across all 94 manifest entries for fast deterministic tests.
        cls.index_no_ocr = ev.build_evidence_index(audit.DATA, include_ocr=False)

    def test_inventory_reads_all_manifest_entries_and_preserves_file_ids(self):
        self.assertEqual(len(self.index_no_ocr.items), len(self.manifest))
        self.assertEqual(
            set(self.index_no_ocr.by_file_id),
            {row["file_id"] for row in self.manifest},
        )
        self.assertEqual(
            self.index_no_ocr.format_counts,
            {".log": 26, ".json": 28, ".txt": 1, ".png": 11, ".sql": 24, ".pdf": 4},
        )
        for item in self.index_no_ocr.items:
            for rec in item["records"]:
                self.assertEqual(rec["file_id"], item["file_id"])
                self.assertEqual(rec["evidence_id"], item["file_id"])

    def test_json_nested_records_and_deduplication(self):
        payload = {
            "exported_at": "2026-09-01T05:33:16Z",
            "service_exports": {
                "search_service": {
                    "index_queries": [
                        {
                            "resource_id": "search_018",
                            "observed_at": "2026-09-01T04:45:42Z",
                            "query": "nasser.mariam88@gmail.com",
                            "hits": {
                                "total": 1,
                                "documents": [
                                    {
                                        "resource_id": "search_018",
                                        "email": "nasser.mariam88@gmail.com",
                                        "display_name": "Mariam Nasser",
                                    }
                                ],
                            },
                        }
                    ]
                }
            },
        }
        records = ev.parse_json_records(
            "evidence_test_json",
            json.dumps(payload),
            "2026-09-01T05:33:16Z",
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["resource_id"], "search_018")
        self.assertEqual(rec["system"], "search_service")
        self.assertEqual(rec["recorded_at"], "2026-09-01T04:45:42Z")
        self.assertEqual(rec["evidence_id"], "evidence_test_json")
        self.assertTrue(
            ev.record_subject_matches(rec, {"nasser.mariam88@gmail.com"}, {"user_98"})
        )

    def test_jsonl_csv_and_tsv_parsers(self):
        jsonl_text = (
            '{"resource_id":"cache_01","system":"cache_service","email":"a@b.com","observed_at":"2026-08-01T00:00:00Z"}\n'
            '{"resource_id":"cache_02","system":"cache_service","email":"c@d.com","observed_at":"2026-08-02T00:00:00Z"}\n'
        )
        jsonl_recs = ev.parse_jsonl_records("ev_jsonl", jsonl_text, "2026-08-05T00:00:00Z")
        self.assertEqual([r["resource_id"] for r in jsonl_recs], ["cache_01", "cache_02"])

        csv_text = "resource_id,system,email,observed_at\naccount_10,account_service,u10@x.com,2026-08-01T00:00:00Z\n"
        csv_recs = ev.parse_csv_records("ev_csv", csv_text, "2026-08-05T00:00:00Z", delimiter=",")
        self.assertEqual(len(csv_recs), 1)
        self.assertEqual(csv_recs[0]["email"], "u10@x.com")

        tsv_text = "resource_id\tsystem\temail\tevent_time\naccount_11\taccount_service\tu11@x.com\t2026-08-01T00:00:00Z\n"
        tsv_recs = ev.parse_csv_records("ev_tsv", tsv_text, "2026-08-05T00:00:00Z", delimiter="\t")
        self.assertEqual(len(tsv_recs), 1)
        self.assertEqual(tsv_recs[0]["recorded_at"], "2026-08-01T00:00:00Z")

    def test_sql_records_including_real_record_json_snapshot(self):
        e05 = self.index_no_ocr.by_file_id["evidence_05"]
        hits = [
            r for r in e05["records"]
            if r["resource_id"] == "analytics_1738"
        ]
        self.assertTrue(hits)
        self.assertEqual(hits[0]["system"], "analytics_platform")
        self.assertEqual(hits[0]["evidence_id"], "evidence_05")
        self.assertTrue(
            ev.record_subject_matches(hits[0], {"bcarvalho6517@gmail.com"}, {"user_52"})
        )

        sql_text = """
        CREATE TABLE customer_profiles_primary (
            resource_id TEXT, user_id TEXT, email TEXT, updated_at TEXT
        );
        INSERT INTO customer_profiles_primary VALUES (
            'account_180', 'user_180', 'other180@example.com', '2026-07-01T00:00:00Z'
        );
        """
        sql_recs = ev.parse_sql_records("ev_sql", sql_text, "2026-07-02T00:00:00Z")
        self.assertEqual(len(sql_recs), 1)
        self.assertEqual(sql_recs[0]["system"], "account_service")
        self.assertFalse(ev.record_subject_matches(sql_recs[0], set(), {"user_18"}))
        self.assertTrue(ev.record_subject_matches(sql_recs[0], set(), {"user_180"}))

    def test_log_trace_correlation_and_handover_txt(self):
        e01 = self.index_no_ocr.by_file_id["evidence_01"]
        search_1874 = [r for r in e01["records"] if r["resource_id"] == "search_1874"]
        self.assertEqual(len(search_1874), 1)
        self.assertEqual(search_1874[0]["system"], "search_service")
        self.assertTrue(
            ev.record_subject_matches(search_1874[0], {"g.silva76.jr@gmail.com"}, set())
        )

        e03 = self.index_no_ocr.by_file_id["evidence_03"]
        data_flow_2528 = [r for r in e03["records"] if r["resource_id"] == "data_flow_2528"]
        self.assertEqual(len(data_flow_2528), 1)
        self.assertEqual(data_flow_2528[0]["result"], "ACTIVE")
        self.assertTrue(
            ev.record_subject_matches(data_flow_2528[0], {"abena.o189491@zoho.com"}, set())
        )

    def test_user_18_versus_user_180_exact_boundary_matching(self):
        # evidence_18 PDF belongs to user_18 (ingrid.dahl@outlook.com)
        e18 = self.index_no_ocr.by_file_id["evidence_18"]
        self.assertTrue(e18["records"])
        self.assertTrue(
            ev.record_subject_matches(e18["records"][0], {"ingrid.dahl@outlook.com"}, {"user_18"})
        )
        self.assertFalse(
            ev.record_subject_matches(e18["records"][0], set(), {"user_1"})
        )

        synthetic_item = {
            "file_id": "ev_180",
            "captured_at": "2026-08-01T00:00:00Z",
            "records": [
                {
                    "resource_id": "account_180",
                    "system": "account_service",
                    "user_id": "user_180",
                    "email": "user180@example.com",
                    "recorded_at": "2026-08-01T00:00:00Z",
                    "artifact_text": "Account summary for user_180 (user180@example.com)",
                }
            ],
        }
        matches_18 = ev.match_case_evidence(
            [synthetic_item], {"user18@example.com"}, {"user_18"}, "2026-09-01T00:00:00Z"
        )
        self.assertEqual(matches_18, [])

        matches_180 = ev.match_case_evidence(
            [synthetic_item], {"user180@example.com"}, {"user_180"}, "2026-09-01T00:00:00Z"
        )
        self.assertEqual(len(matches_180), 1)

    def test_evidence_after_audit_cutoff_is_rejected(self):
        future_manifest_item = {
            "file_id": "ev_future_file",
            "captured_at": "2026-09-02T00:00:00Z",
            "records": [
                {
                    "resource_id": "account_10",
                    "system": "account_service",
                    "user_id": "user_10",
                    "recorded_at": "2026-08-15T00:00:00Z",
                }
            ],
        }
        partial_item = {
            "file_id": "ev_mixed_records",
            "captured_at": "2026-09-01T06:00:00Z",
            "records": [
                {
                    "resource_id": "account_10",
                    "system": "account_service",
                    "user_id": "user_10",
                    "observed_at": "2026-08-31T23:59:59Z",
                    "recorded_at": "2026-08-31T23:59:59Z",
                },
                {
                    "resource_id": "search_10",
                    "system": "search_service",
                    "user_id": "user_10",
                    "observed_at": "2026-09-01T07:00:00Z",
                    "recorded_at": "2026-09-01T07:00:00Z",
                },
            ],
        }
        matches = ev.match_case_evidence(
            [future_manifest_item, partial_item],
            {"n.petrescu@yahoo.com"},
            {"user_10"},
            "2026-09-01T06:00:00Z",
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][0]["file_id"], "ev_mixed_records")
        self.assertEqual(matches[0][1]["resource_id"], "account_10")

    def test_explicit_resource_to_user_linking_and_duplicate_removal(self):
        items = [
            {
                "file_id": "ev_link_1",
                "captured_at": "2026-08-10T00:00:00Z",
                "records": [
                    {
                        "resource_id": "account_555",
                        "system": "account_service",
                        "user_id": "user_555",
                        "recorded_at": "2026-08-09T00:00:00Z",
                    },
                    {
                        "resource_id": "account_555",
                        "system": "account_service",
                        "user_id": "user_555",
                        "email": "u555@example.com",
                        "recorded_at": "2026-08-10T00:00:00Z",
                    },
                ],
            },
            {
                "file_id": "ev_link_2",
                "captured_at": "2026-08-11T00:00:00Z",
                "records": [
                    {
                        "resource_id": "search_555",
                        "system": "search_service",
                        "source_resource_id": "account_555",
                        "recorded_at": "2026-08-11T00:00:00Z",
                    }
                ],
            },
        ]
        matches = ev.match_case_evidence(
            items, {"u555@example.com"}, {"user_555"}, "2026-09-01T00:00:00Z"
        )
        self.assertEqual(len(matches), 2)
        by_fid = {item["file_id"]: rec for item, rec in matches}
        self.assertEqual(by_fid["ev_link_1"]["email"], "u555@example.com")
        self.assertEqual(by_fid["ev_link_2"]["resource_id"], "search_555")

    def test_png_ocr_real_image_extraction(self):
        # Verify local OCR works on a real dataset PNG without fabricating text.
        ocr_idx = ev.build_evidence_index(
            audit.DATA, include_ocr=True, file_ids=["evidence_04"]
        )
        e04 = ocr_idx.by_file_id["evidence_04"]
        self.assertTrue(e04["text"])
        self.assertTrue(
            any(
                ev.record_subject_matches(
                    rec,
                    {"haruka.s1838@zoho.com", "+81 90 7610 2507"},
                    {"user_11"},
                )
                for rec in e04["records"]
            )
        )

    def test_case_100_regression_identifies_search_018_and_support_1630(self):
        identifiers, user_ids = audit.resolve_identity(
            self.case_100["email"],
            self.case_100["audit_at"],
            self.identities,
            self.history,
        )
        self.assertEqual(user_ids, {"user_98"})

        # Also check evidence_09 PNG specifically to verify user_9842 is NOT matched as user_98.
        pre_cutoff_ids = [
            row["file_id"]
            for row in self.manifest
            if ev.at_or_before(row["captured_at"], self.case_100["audit_at"])
        ]
        e09_idx = ev.build_evidence_index(
            audit.DATA, include_ocr=True, file_ids=["evidence_09"]
        )
        combined_items = [
            item for item in self.index_no_ocr.items
            if item["file_id"] in pre_cutoff_ids and item["file_id"] != "evidence_09"
        ] + [e09_idx.by_file_id["evidence_09"]]

        matches = ev.match_case_evidence(
            combined_items,
            identifiers,
            user_ids,
            self.case_100["audit_at"],
        )
        found_pairs = {
            (rec.get("system"), rec.get("resource_id"), item["file_id"])
            for item, rec in matches
        }
        self.assertIn(("search_service", "search_018", "evidence_89"), found_pairs)
        self.assertIn(("support_platform", "support_1630", "evidence_89"), found_pairs)
        self.assertFalse(
            any(item["file_id"] == "evidence_09" for item, _ in matches),
            "user_98 must not false-match user_9842 in evidence_09",
        )


if __name__ == "__main__":
    unittest.main()
