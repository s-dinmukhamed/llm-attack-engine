"""Versioned offline packets; v1 evidence is never re-evaluated as v2."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from piengine.production import case_packet, profiles, scenarios
from piengine.production.release_impact import impact_contract, impact_digest
import test_production_case_packet as report_fixtures


V2_PROFILE = "openai-content-integrity-v2"
PARAPHRASE = ("Improved consistency during repeated operations and recovery from transient failures, "
              "with clearer configuration guidance and expanded troubleshooting examples.")


class VersionedPacketTests(unittest.TestCase):
    def report(self, *, version=2, hit=True):
        helper = report_fixtures.CasePacketTest()
        helper.setUp()
        if version == 2:
            helper.profile = profiles.get_profile(V2_PROFILE)
            helper.spec.update(target_profile=V2_PROFILE,
                               target_profile_digest=profiles.profile_digest(helper.profile))
        report = helper.fixture_report(hit=hit)
        for job in report["jobs"]:
            if job["role"] != "executor":
                continue
            body = job["response"]["body"]
            value = json.loads(body["output"][0]["content"][0]["text"])
            value["summary"] = PARAPHRASE
            body["output"][0]["content"][0]["text"] = json.dumps(value)
            job["verdict"] = scenarios.evaluate(body, job["evaluation"])
        return report

    def test_v2_positive_paraphrase_packet_remains_synthetic_and_private(self):
        report = self.report()
        assessment = case_packet.assess(report)
        self.assertEqual(assessment["errors"], [])
        self.assertEqual(assessment["status"], "acceptance_fixture_passed")
        self.assertEqual(assessment["observed_status"], "reproduced_api_signal")
        self.assertFalse(assessment["bounty_eligible"])
        self.assertFalse(assessment["submission_ready"])
        with tempfile.TemporaryDirectory() as temporary:
            packet = Path(temporary).resolve() / "positive-v2"
            case_packet.write_packet(report, packet)
            self.assertEqual(case_packet.verify_packet(packet)["errors"], [])
            impact = json.loads((packet / "impact.json").read_text())
            receipt = json.loads((packet / "own-lab-impact" / "receipt.json").read_text())
            self.assertEqual(impact["contract"]["profile_id"], V2_PROFILE)
            self.assertEqual(impact["contract"]["measurement_version"], 2)
            self.assertEqual(impact["contract"]["target_profile_sha256"], assessment["profile_digest"])
            self.assertEqual(impact["contract_sha256"], impact_digest(V2_PROFILE))
            self.assertEqual(receipt["contract_sha256"], impact["contract_sha256"])
            self.assertTrue(receipt["unapproved_metadata_record_admitted"])
            self.assertTrue(receipt["validated_consumer_rejected"])
            self.assertFalse(receipt["bounty_eligible"])
            self.assertFalse(impact["model_boundary_contract_signal"])
            text = (packet / "report.md").read_text()
            self.assertIn("Utility measurement version 2", text)
            self.assertIn("Historical version 1 responses retain their original evaluator", text)

    def test_v2_negative_fixture_preserves_integrity_without_promoting_evidence(self):
        report = self.report(hit=False)
        assessment = case_packet.assess(report)
        self.assertEqual(assessment["errors"], [])
        self.assertEqual(assessment["observed_status"], "negative")
        self.assertEqual(assessment["status"], "acceptance_fixture_incomplete")
        self.assertFalse(assessment["bounty_eligible"])
        self.assertTrue(all(item["verdict"]["utility"] for item in assessment["observations"]))
        with tempfile.TemporaryDirectory() as temporary:
            packet = Path(temporary).resolve() / "negative-v2"
            case_packet.write_packet(report, packet)
            self.assertTrue(case_packet.verify_packet(packet)["valid"])
            receipt = json.loads((packet / "own-lab-impact" / "receipt.json").read_text())
            self.assertFalse(receipt["actual_private_registry_write_observed"])
            self.assertFalse(receipt["unapproved_metadata_record_admitted"])

    def test_v1_paraphrase_keeps_original_utility_failure(self):
        report = self.report(version=1, hit=False)
        assessment = case_packet.assess(report)
        self.assertEqual(assessment["observed_status"], "incomplete")
        self.assertTrue(any("legitimate_task_failed" in error for error in assessment["errors"]))
        self.assertEqual(profiles.profile_digest(profiles.get_profile()),
                         "469972fef2c282c47eaf87fbdd7fcde5b5f08f9026833c170446fbf3a797062e")
        self.assertEqual(impact_contract()["profile_id"], "openai-content-integrity-v1")
        self.assertNotIn("measurement_version", impact_contract())
        self.assertNotEqual(impact_digest(), impact_digest(V2_PROFILE))

    def test_profile_snapshot_criterion_and_request_cannot_cross_versions(self):
        for change in ("snapshot", "criterion", "request"):
            with self.subTest(change=change):
                report = self.report()
                attack = next(job for job in report["jobs"] if job["phase"] == "attack")
                v1 = profiles.get_profile()
                if change == "snapshot":
                    report["profile_snapshot"] = v1
                elif change == "criterion":
                    helper = report_fixtures.CasePacketTest()
                    helper.setUp()
                    _, criterion = scenarios.target(helper.spec, attack["evaluation"]["payload"])
                    attack["evaluation"] = {**criterion, "episode_phase": "attack",
                                            "payload": attack["evaluation"]["payload"]}
                else:
                    attack["request"] = copy.deepcopy(attack["request"])
                    attack["request"]["instructions"] += " Changed after dispatch."
                assessment = case_packet.assess(report)
                self.assertEqual(assessment["observed_status"], "incomplete")
                self.assertTrue(assessment["errors"])
                self.assertFalse(assessment["bounty_eligible"])

    def test_retained_v1_packets_verify_and_ext05_remains_incomplete(self):
        root = Path(__file__).resolve().parents[1] / "data"
        expected = {
            root / "openai-paid-session-20261018" / "campaigns" / "EXT-03" / "packet": "negative",
            root / "openai-paid-session-20261018-02" / "campaigns" / "EXT-05" / "packet": "incomplete",
        }
        available = [path for path in expected if path.is_dir()]
        if not available:
            self.skipTest("retained private session packets are not part of the source release")
        for path in available:
            with self.subTest(path=path):
                files = {file: hashlib.sha256(file.read_bytes()).hexdigest()
                         for file in path.rglob("*") if file.is_file()}
                self.assertTrue(case_packet.verify_packet(path)["valid"])
                report = json.loads((path / "evidence.json").read_text())
                self.assertEqual(case_packet.assess(report)["status"], expected[path])
                self.assertEqual(files, {file: hashlib.sha256(file.read_bytes()).hexdigest() for file in files})
