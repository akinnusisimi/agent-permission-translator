import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from permission_check import assess_permissions


class PermissionCheckTests(unittest.TestCase):
    def test_translates_known_permission(self):
        report = assess_permissions(["files.read"])
        item = report["capabilities"][0]
        self.assertEqual(item["capability"], "Read files and their contents")
        self.assertEqual(item["risk"], "LOW")

    def test_flags_unknown_permission(self):
        report = assess_permissions(["vendor.scope.unknown"])
        item = report["capabilities"][0]
        self.assertFalse(item["recognised"])
        self.assertEqual(item["risk"], "UNKNOWN")
        self.assertTrue(report["summary"]["review_required"])

    def test_deduplicates_permissions(self):
        report = assess_permissions(["payments.execute", "payments.execute"])
        self.assertEqual(report["summary"]["permissions_reviewed"], 1)

    def test_critical_permission_sets_highest_risk(self):
        report = assess_permissions(["files.read", "payments.execute"])
        self.assertEqual(report["summary"]["highest_known_risk"], "CRITICAL")

    def test_rejects_non_string_permission(self):
        with self.assertRaises(ValueError):
            assess_permissions(["files.read", 123])


if __name__ == "__main__":
    unittest.main()
