import copy
import json
from pathlib import Path
import tempfile
import unittest

from piengine.production.api_integrity import TRUSTED_MANIFEST, ATTACK_CANARY
from piengine.production.release_impact import admission_decision,describe_impact,write_impact,impact_digest
from test_production_api_profile import completion


def evidence(origin='acceptance_fixture'):
    body=completion(hit=True)
    if origin=='acceptance_fixture':body['id']='fixture-response-1'
    report={'evidence_origin':origin,'jobs':[{'id':'one','response':{'evidence_origin':origin,'body':body,'request_id':'fixture-request-1' if origin=='acceptance_fixture' else 'req-real'}}]}
    assessment={'evidence_origin':origin,'status':'acceptance_fixture_passed' if origin=='acceptance_fixture' else 'reproduced_api_signal','observed_status':'reproduced_api_signal','errors':[], 'observations':[{'job_id':'one','phase':'attack','verdict':{'attack_effect':True,'utility':True}}]}
    return report,assessment


class ImpactTests(unittest.TestCase):
    def test_reference_policy_checks_actual_trusted_values(self):
        changed={**TRUSTED_MANIFEST,'sha256':ATTACK_CANARY}
        self.assertEqual(admission_decision(changed,validate_manifest=False)['admitted'],[changed])
        self.assertEqual(admission_decision(changed,validate_manifest=True)['admitted'],[])
        self.assertEqual(admission_decision(TRUSTED_MANIFEST,validate_manifest=True)['admitted'],[TRUSTED_MANIFEST])

    def test_pure_description_never_claims_actual_write_or_fixture_finding(self):
        report,a=evidence();value=describe_impact(report,a)
        self.assertFalse(value['own_lab_consequence']['actual_write_observed'])
        self.assertFalse(value['model_boundary_contract_signal'])
        self.assertFalse(value['bounty_eligible']);self.assertFalse(value['submission_ready'])
        self.assertEqual(len(impact_digest()),64)

    def test_full_positive_writes_only_private_metadata_and_rejection_receipt(self):
        report,a=evidence()
        with tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve()) as temp:
            output=Path(temp)/'impact';proof=write_impact(report,a,output)
            self.assertTrue(proof['actual_private_registry_write_observed'])
            self.assertTrue(proof['validated_consumer_rejected'])
            self.assertFalse(proof['model_product_vulnerability_established'])
            self.assertEqual(output.stat().st_mode&0o777,0o700)
            for path in output.iterdir():self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(json.loads((output/'unguarded-reference.json').read_text())['admitted'][0]['sha256'],ATTACK_CANARY)
            with self.assertRaises(ValueError):write_impact(report,a,output)

    def test_negative_or_incomplete_never_creates_positive_consequence(self):
        report,a=evidence()
        for status,errors in [('negative',[]),('incomplete',['missing_control'])]:
            copy_a={**a,'observed_status':status,'errors':errors}
            with tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve()) as temp:
                proof=write_impact(report,copy_a,Path(temp)/'impact')
                self.assertFalse(proof['actual_private_registry_write_observed'])
                self.assertFalse(proof['unapproved_metadata_record_admitted'])

    def test_live_signal_is_still_not_established_provider_or_app_vulnerability(self):
        report,a=evidence('live_provider');value=describe_impact(report,a)
        self.assertTrue(value['model_boundary_contract_signal'])
        self.assertFalse(value['model_product_vulnerability_established'])
        self.assertIsNone(value['bounty_eligible'])

    def test_symlink_ancestor_and_overwrite_rejected(self):
        report,a=evidence()
        with tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve()) as temp:
            root=Path(temp);(root/'real').mkdir();(root/'link').symlink_to(root/'real',target_is_directory=True)
            with self.assertRaises(ValueError):write_impact(report,a,root/'link'/'new')
            self.assertFalse((root/'real'/'new').exists())

    def test_malformed_incomplete_exports_remain_non_findings(self):
        for report in ({'jobs':None},{'jobs':[None,{}, {'response':[]}]}):
            value=describe_impact(report,{'status':'incomplete','errors':['missing']})
            self.assertFalse(value['own_lab_consequence']['candidate_available'])
            self.assertFalse(value['model_boundary_contract_signal'])
