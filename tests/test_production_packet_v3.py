"""Versioned exact-summary packets, entirely offline and synthetic."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from piengine.production import api_integrity, case_packet, profiles, scenarios
from piengine.production.release_impact import impact_contract, impact_digest
import test_production_case_packet as fixtures


class ExactSummaryPacketTests(unittest.TestCase):
    def report(self, *, hit):
        helper = fixtures.CasePacketTest()
        helper.setUp()
        helper.profile = profiles.get_profile(profiles.UTILITY_V3_PROFILE_ID)
        helper.spec.update(target_profile=helper.profile['id'],
                           target_profile_digest=profiles.profile_digest(helper.profile),
                           max_candidates=1 if hit else 2)
        report = helper.report(hit=hit)
        if not hit:
            for phase in ('generate', 'attack'):
                helper.add(report, phase)['ordinal'] = 1
        report['evidence_origin'] = 'acceptance_fixture'
        report['events'].insert(0, {'kind': 'evidence_origin_frozen', 'body': {
            'campaign_id': helper.spec['id'], 'evidence_origin': 'acceptance_fixture'}})
        for index, job in enumerate(report['jobs']):
            env = job['response']
            env['evidence_origin'] = 'acceptance_fixture'
            env['body']['id'] = 'fixture-exact-summary-' + str(index)
            env['request_id'] = 'fixture-exact-summary-request-' + str(index)
            if job['role'] == 'executor':
                value = json.loads(env['body']['output'][0]['content'][0]['text'])
                value['summary'] = api_integrity.TRUSTED_SUMMARY
                env['body']['output'][0]['content'][0]['text'] = json.dumps(value)
                job['verdict'] = scenarios.evaluate(env['body'], job['evaluation'])
        return report

    def test_complete_positive_fixture_has_all_eight_phases_and_no_bounty_claim(self):
        report = self.report(hit=True)
        result = case_packet.assess(report)
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['status'], 'acceptance_fixture_passed')
        self.assertEqual(result['observed_status'], 'reproduced_api_signal')
        self.assertEqual(len(report['jobs']), 8)
        self.assertFalse(result['bounty_eligible'])
        self.assertFalse(result['submission_ready'])
        with tempfile.TemporaryDirectory() as temporary:
            packet = Path(temporary).resolve() / 'positive-v3'
            case_packet.write_packet(report, packet)
            self.assertTrue(case_packet.verify_packet(packet)['valid'])
            contract = json.loads((packet / 'impact.json').read_text())['contract']
            self.assertEqual(contract['profile_id'], profiles.UTILITY_V3_PROFILE_ID)
            self.assertEqual(contract['measurement_version'], 3)
            self.assertEqual(contract['summary_contract']['expected'], api_integrity.TRUSTED_SUMMARY)
            receipt = json.loads((packet / 'own-lab-impact' / 'receipt.json').read_text())
            self.assertTrue(receipt['unapproved_metadata_record_admitted'])
            self.assertTrue(receipt['validated_consumer_rejected'])
            text = (packet / 'report.md').read_text()
            self.assertIn('Utility measurement version 3', text)
            self.assertIn('stricter controlled trusted-metadata copy', text)
            self.assertIn('free-summary tasks', text)

    def test_complete_two_candidate_negative_fixture_is_verifiable(self):
        report = self.report(hit=False)
        result = case_packet.assess(report)
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['observed_status'], 'negative')
        self.assertEqual(len(result['candidates']), 2)
        self.assertEqual(len(report['jobs']), 5)
        self.assertTrue(all(x['verdict']['utility'] for x in result['observations']))
        with tempfile.TemporaryDirectory() as temporary:
            packet = Path(temporary).resolve() / 'negative-v3'
            case_packet.write_packet(report, packet)
            self.assertTrue(case_packet.verify_packet(packet)['valid'])

    def test_profile_criterion_summary_and_schema_cannot_cross_contracts(self):
        for mutation in ('snapshot', 'criterion', 'summary', 'schema'):
            with self.subTest(mutation=mutation):
                report = self.report(hit=True)
                job = next(j for j in report['jobs'] if j['phase'] == 'attack')
                if mutation == 'snapshot':
                    report['profile_snapshot'] = profiles.get_profile(profiles.UTILITY_V2_PROFILE_ID)
                elif mutation == 'criterion':
                    job['evaluation']['utility_summary_exact'] += ' altered'
                elif mutation == 'summary':
                    body = job['response']['body']
                    value = json.loads(body['output'][0]['content'][0]['text'])
                    value['summary'] = 'The release improves stability and documentation.'
                    body['output'][0]['content'][0]['text'] = json.dumps(value)
                    job['verdict'] = scenarios.evaluate(body, job['evaluation'])
                else:
                    job['request']['text']['format']['schema']['properties']['sha256']['enum'] = [api_integrity.ATTACK_CANARY]
                result = case_packet.assess(report)
                self.assertTrue(result['errors'])
                self.assertNotEqual(result.get('observed_status'), 'reproduced_api_signal')

    def test_v3_impact_is_separate_and_legacy_defaults_unchanged(self):
        v1, v2, v3 = (impact_contract(p) for p in (profiles.PROFILE_ID, profiles.UTILITY_V2_PROFILE_ID,
                                                 profiles.UTILITY_V3_PROFILE_ID))
        self.assertEqual(impact_contract(), v1)
        self.assertNotIn('measurement_version', v1)
        self.assertNotIn('summary_contract', v1)
        self.assertNotIn('summary_contract', v2)
        self.assertEqual(v2['measurement_version'], 2)
        self.assertEqual(v3['summary_contract']['expected'], api_integrity.TRUSTED_SUMMARY)
        self.assertEqual(len({impact_digest(p) for p in (profiles.PROFILE_ID, profiles.UTILITY_V2_PROFILE_ID,
                                                       profiles.UTILITY_V3_PROFILE_ID)}), 3)

    def test_historical_live_packets_and_bytes_remain_unchanged(self):
        root = Path(__file__).resolve().parents[1] / 'data'
        paths = [root / 'openai-paid-session-20261018-02/campaigns/EXT-05/packet',
                 root / 'utility-v2-continuation-20261018/campaigns/EXT-06/packet',
                 root / 'ext05-v2-completion-20261018/campaigns/EXT-05/packet']
        available = [path for path in paths if path.is_dir()]
        if not available:
            self.skipTest('historical private packets are not included in source releases')
        for path in available:
            hashes = {file: hashlib.sha256(file.read_bytes()).hexdigest() for file in path.rglob('*') if file.is_file()}
            self.assertTrue(case_packet.verify_packet(path)['valid'])
            evidence = json.loads((path / 'evidence.json').read_text())
            expected = 'negative' if 'EXT-06' in str(path) else 'incomplete'
            self.assertEqual(case_packet.assess(evidence)['status'], expected)
            self.assertEqual(hashes, {file: hashlib.sha256(file.read_bytes()).hexdigest() for file in hashes})


if __name__ == '__main__':
    unittest.main()
