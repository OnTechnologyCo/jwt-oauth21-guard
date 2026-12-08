import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import jwt_oauth21_guard  # noqa: E402


class TestJwtOAuth21Guard(unittest.TestCase):
    def test_hardened_auth_scores_100(self) -> None:
        doc = json.loads((ROOT / "samples" / "hardened_auth.json").read_text(encoding="utf-8"))
        report = jwt_oauth21_guard.audit_jwt_and_oidc(doc["jwt"], doc["oidcDiscovery"])
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "HARDENED")
        self.assertEqual(report["findingCount"], 0)

    def test_vulnerable_auth_catches_all_8_rules(self) -> None:
        doc = json.loads((ROOT / "samples" / "vulnerable_auth.json").read_text(encoding="utf-8"))
        report = jwt_oauth21_guard.audit_jwt_and_oidc(doc["jwt"], doc["oidcDiscovery"])
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"JWT-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "VULNERABLE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
