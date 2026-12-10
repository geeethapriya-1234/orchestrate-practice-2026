import hashlib
import sys
import unittest
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import main as audit  # noqa: E402


class TestIdentityResolution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identities = audit.read_csv(audit.DATA / "user_identities.csv")
        cls.history = audit.read_csv(audit.DATA / "user_audit_log.csv")
        requests = audit.read_csv(audit.DATA / "deletion_requests.csv")
        cls.case_100 = next(r for r in requests if r["case_id"] == "case_100")

    def test_case_100_and_user_98_at_audit_cutoff(self):
        identifiers, user_ids = audit.resolve_identity(
            self.case_100["email"],
            self.case_100["audit_at"],
            self.identities,
            self.history,
        )
        self.assertEqual(user_ids, {"user_98"})
        self.assertIn("nasser.mariam88@gmail.com", identifiers)
        self.assertIn("nasser.mariam@gmail.com", identifiers)
        self.assertIn("mariam nasser", identifiers)
        self.assertIn("+971 54 770 5148", identifiers)
        self.assertIn(
            "1fb889a86885d20c89078754af088be580a899073865e6991b42ce60333dcad4",
            identifiers,
        )
        self.assertIn(
            "f4e9abcb5082caba70103ebee3257753e7cbb75302913ab60b2af432c607eded",
            identifiers,
        )

    def test_user_98_before_email_change_excludes_future_values(self):
        pre_change_cutoff = "2026-04-01T00:00:00Z"

        identifiers, user_ids = audit.resolve_identity(
            "NASSER.MARIAM88@GMAIL.COM",
            pre_change_cutoff,
            self.identities,
            self.history,
        )
        self.assertEqual(user_ids, {"user_98"})
        self.assertIn("nasser.mariam88@gmail.com", identifiers)
        self.assertIn("mariam nasser", identifiers)
        self.assertIn("+971 54 770 5148", identifiers)
        self.assertIn(
            "1fb889a86885d20c89078754af088be580a899073865e6991b42ce60333dcad4",
            identifiers,
        )
        self.assertNotIn("nasser.mariam@gmail.com", identifiers)
        self.assertNotIn(
            "f4e9abcb5082caba70103ebee3257753e7cbb75302913ab60b2af432c607eded",
            identifiers,
        )

        # Future email must not resolve user_98 before the change occurred.
        future_identifiers, future_user_ids = audit.resolve_identity(
            "nasser.mariam@gmail.com",
            pre_change_cutoff,
            self.identities,
            self.history,
        )
        self.assertEqual(future_user_ids, set())
        self.assertNotIn("nasser.mariam88@gmail.com", future_identifiers)

    def test_multi_hop_history_intermediate_cutoff(self):
        # user_10: nadia.ionescu@yahoo.com -> nadia.petrescu@yahoo.com (2025-12-13)
        #          -> n.petrescu@yahoo.com (2026-04-12)
        mid_cutoff = "2026-02-01T00:00:00Z"
        identifiers, user_ids = audit.resolve_identity(
            "nadia.ionescu@yahoo.com",
            mid_cutoff,
            self.identities,
            self.history,
        )
        self.assertEqual(user_ids, {"user_10"})
        self.assertIn("nadia.ionescu@yahoo.com", identifiers)
        self.assertIn("nadia.petrescu@yahoo.com", identifiers)
        self.assertIn("nadia petrescu", identifiers)
        self.assertIn("+40 723 481 638", identifiers)
        self.assertIn(
            "708ef5640eec7c7aa89a6dc39793c5df6f9bca6968397f46a8f44ff1bdde75f5",
            identifiers,
        )
        self.assertIn(
            "e407f542e6f638d23b7efa7c74bacfb3ee6c3991ca6625ad36c8dcb7dffa144a",
            identifiers,
        )
        self.assertNotIn("n.petrescu@yahoo.com", identifiers)
        self.assertNotIn(
            "6385b5b5e70720c197abedd379f714bb84330a9c7bc86bbb4bfbc4405bdba326",
            identifiers,
        )

    def test_post_cutoff_phone_change_preserves_pre_cutoff_identity(self):
        email = "alice.pre@example.com"
        email_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
        identities = [
            {
                "user_id": "user_sync",
                "name": "Alice Pre",
                "email": email,
                "phone": "+1 555 0199",
                "email_hash": email_hash,
                "updated_at": "2026-10-05T12:00:00Z",
            }
        ]
        history = [
            {
                "audit_id": "audit_1",
                "user_id": "user_sync",
                "event_time": "2026-06-01T10:00:00Z",
                "field_name": "phone",
                "old_value": "+1 555 0100",
                "new_value": "+1 555 0150",
            },
            {
                "audit_id": "audit_2",
                "user_id": "user_sync",
                "event_time": "2026-10-05T12:00:00Z",
                "field_name": "phone",
                "old_value": "+1 555 0150",
                "new_value": "+1 555 0199",
            },
        ]

        identifiers, user_ids = audit.resolve_identity(
            "  Alice.Pre@example.com ",
            "2026-09-01T00:00:00Z",
            identities,
            history,
        )
        self.assertEqual(user_ids, {"user_sync"})
        self.assertIn("alice pre", identifiers)
        self.assertIn(email, identifiers)
        self.assertIn(email_hash, identifiers)
        self.assertIn("+1 555 0100", identifiers)
        self.assertIn("+1 555 0150", identifiers)
        self.assertNotIn("+1 555 0199", identifiers)

    def test_future_user_without_pre_cutoff_history_not_resolved(self):
        identities = [
            {
                "user_id": "user_future",
                "name": "Future User",
                "email": "future@example.com",
                "phone": "+1 555 0999",
                "email_hash": hashlib.sha256(b"future@example.com").hexdigest(),
                "updated_at": "2026-11-01T00:00:00Z",
            }
        ]
        identifiers, user_ids = audit.resolve_identity(
            "future@example.com",
            "2026-09-01T00:00:00Z",
            identities,
            [],
        )
        self.assertEqual(user_ids, set())
        self.assertEqual(
            identifiers,
            {
                "future@example.com",
                hashlib.sha256(b"future@example.com").hexdigest(),
            },
        )


if __name__ == "__main__":
    unittest.main()
