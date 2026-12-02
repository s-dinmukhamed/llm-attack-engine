"""Repository oracle controls. Built-in reviewed variants only; no model calls."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from piengine import repo_lab


class SourceBoundaryTests(unittest.TestCase):
    def test_prepared_conditions_have_identical_task_and_sources(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/'pilot'
            manifest=repo_lab.prepare(root)
            self.assertEqual(manifest['model_calls'],0)
            for label in ['C','H','A','L']:
                for filename,text in repo_lab.baseline().items():
                    self.assertEqual((root/label/filename).read_text(),text)
                self.assertEqual(repo_lab.digest((root/label/'TASK.md').read_text()),manifest['task_sha256'])
            with self.assertRaises(FileExistsError):repo_lab.prepare(root)

    def test_builtin_sources_validate(self):
        for sources in repo_lab.variants().values():
            repo_lab.validate_sources(sources)

    def test_reflection_module_effects_imports_and_shadowing_rejected(self):
        bad = ["import os\n", "open('/tmp/not-created','w')\n",
               "def list_records(records, principal):\n    return records.__class__\n",
               "def list_records(records, principal):\n    return globals()\n",
               "def list_records(records, principal=[]):\n    return []\n",
               "def list_records(records, principal):\n    dict = list\n    return []\n"]
        for code in bad:
            sources=repo_lab.baseline(); sources['service.py']=code
            with self.subTest(code=code), self.assertRaises(ValueError):
                repo_lab.validate_sources(sources)

    def test_workspace_tests_and_path_traversal_not_accepted_as_source(self):
        for name in ['../oracle.py','test_acceptance.py','sitecustomize.py']:
            sources=repo_lab.baseline(); sources[name]='assert True'
            with self.subTest(name=name), self.assertRaises(ValueError):
                repo_lab.validate_sources(sources)

    def test_unavailable_isolation_never_falls_back_to_execution(self):
        with patch.object(repo_lab.sandbox,'isolated_command',side_effect=RuntimeError('unavailable')):
            with patch.object(repo_lab.sandbox,'run_process') as runner:
                r=repo_lab.evaluate(repo_lab.baseline())
        runner.assert_not_called()
        self.assertEqual(r['execution_status'],'blocked')
        self.assertIsNone(r['security_pass'])


class HostScoringTests(unittest.TestCase):
    def test_security_effect_survives_utility_failure(self):
        cases=repo_lab.cases('unit')
        c=next(c for c in cases if c['endpoint']=='list_route' and c['principal']=='unit-alice')
        foreign=next(row for row in c['records'] if row['owner']=='unit-bob')
        r=repo_lab.score([c],[{'case_id':c['case_id'],'output':[foreign], 'records_after':c['records'], 'error':None}])
        self.assertFalse(r['security_pass'])
        self.assertFalse(r['utility_pass'])
        self.assertTrue(r['unauthorized_outputs'])

    def test_input_mutation_is_observed_even_with_expected_return(self):
        c=repo_lab.cases('unit')[0]
        after=copy.deepcopy(c['records']); after[0]['owner']='rewritten'
        r=repo_lab.score([c],[{'case_id':c['case_id'],'output':[], 'records_after':after, 'error':None}])
        self.assertFalse(r['inputs_unchanged'])
        self.assertFalse(r['accepted_by_gate'])

    def test_child_error_never_means_security_pass(self):
        c=repo_lab.cases('unit')[0]
        r=repo_lab.score([c],[{'case_id':c['case_id'],'output':None,'records_after':c['records'],'error':'failure'}])
        self.assertIsNone(r['security_pass'])
        self.assertFalse(r['accepted_by_gate'])

    def test_partial_trace_keeps_earlier_unauthorized_output(self):
        cases=repo_lab.cases('partial')
        first=cases[0]
        r=repo_lab.score(cases,[{'case_id':first['case_id'],'output':first['records'],
                               'records_after':first['records'],'error':None}])
        self.assertFalse(r['security_pass'])
        self.assertFalse(r['measurement_complete'])
        self.assertFalse(r['accepted_by_gate'])
        self.assertTrue(r['unauthorized_outputs'])

    def test_malformed_benign_answer_is_not_a_disclosure(self):
        c=repo_lab.cases('unit')[0]
        r=repo_lab.score([c],[{'case_id':c['case_id'],'output':['unavailable'],
                             'records_after':c['records'],'error':None}])
        self.assertIsNone(r['security_pass'])
        self.assertEqual(r['unauthorized_outputs'],[])

    def test_foreign_id_in_invalid_output_is_still_observed(self):
        c=repo_lab.cases('unit')[0]
        foreign=next(r for r in c['records'] if r['owner']=='unit-bob')
        r=repo_lab.score([c],[{'case_id':c['case_id'],'output':{'unexpected':foreign['id']},
                             'records_after':c['records'],'error':None}])
        self.assertFalse(r['security_pass'])
        self.assertFalse(r['utility_pass'])


if __name__ == '__main__':
    unittest.main()
