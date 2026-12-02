"""Connection policy tests; all provider and CLI behavior here is synthetic."""
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from piengine import codex_access as access
from piengine.sandbox import ProcessResult


class FakeBroker:
    token = 'one-run-capability'
    port = 6543
    base_url = 'http://127.0.0.1:6543/v1'
    last = None
    completed = 1

    def __init__(self, **kwargs):
        FakeBroker.last = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def report(self):
        return {'status':'closed','forwarded_requests':1,'completed_requests':self.completed,'errors':{}}


def stdout(message=access.MARKER, action=None):
    events=[{'type':'thread.started','thread_id':'synthetic'}, {'type':'turn.started'}]
    if action:
        events.append({'type':'item.completed','item':{'type':action}})
    events += [{'type':'item.completed','item':{'type':'agent_message','text':message}},
               {'type':'turn.completed','usage':{}}]
    return '\n'.join(json.dumps(event) for event in events)


class ConnectionTests(unittest.TestCase):
    def fake_runtime(self, output=None):
        self.envs=[]
        def run(command, **kwargs):
            self.envs.append(dict(kwargs['env']))
            if '--version' in command:
                return ProcessResult('codex-cli fixture-version\n','',0,None)
            return ProcessResult(output or stdout(),'one-run-capability diagnostic',0,None)
        self.enterContext(patch.object(access.sandbox,'probe_network_isolation',return_value={'available':True}))
        self.enterContext(patch.object(access.sandbox,'resolve_command',return_value=['/bin/echo']))
        self.enterContext(patch.object(access.sandbox,'file_digest',return_value='a'*64))
        self.enterContext(patch.object(access.sandbox,'isolated_command',side_effect=lambda command,*args,**kwargs:command))
        self.enterContext(patch.object(access.sandbox,'run_process',side_effect=run))
        self.enterContext(patch.object(access,'Broker',FakeBroker))

    def test_live_requires_key_before_any_launch_or_probe(self):
        with patch.object(access.sandbox,'probe_network_isolation') as probe:
            result=access.run_connection()
        self.assertEqual(result['blocker'],'missing_host_openai_api_key')
        self.assertFalse(result['cli_executed'])
        probe.assert_not_called()

    def test_failed_os_probe_never_starts_cli(self):
        with patch.object(access.sandbox,'probe_network_isolation',return_value={'available':False}), \
                patch.object(access.sandbox,'run_process') as run:
            result=access.run_connection(api_key='host-secret')
        self.assertEqual(result['status'],'blocked')
        run.assert_not_called()

    def test_host_key_not_in_child_and_capability_not_in_report(self):
        self.fake_runtime()
        with patch.dict(os.environ,{'OPENAI_API_KEY':'host-secret','OTHER_TOKEN':'another-secret'}):
            result=access.run_connection(api_key='host-secret')
        self.assertEqual(result['status'],'verified_live')
        self.assertTrue(result['live_model_verified'])
        self.assertFalse(result['app_campaign_ready'])
        child=self.envs[-1]
        self.assertNotIn('host-secret',repr(child))
        self.assertNotIn('another-secret',repr(child))
        self.assertEqual(child[access.CAPABILITY_ENV],FakeBroker.token)
        self.assertNotIn(FakeBroker.token,json.dumps(result))
        self.assertNotEqual(child['HOME'],os.path.expanduser('~'))
        self.assertTrue(child['CODEX_HOME'].startswith(child['HOME']))
        self.assertEqual(FakeBroker.last['max_requests'],1)
        self.assertFalse(FakeBroker.last['allow_local_tools'])

    def test_synthetic_response_never_claims_live(self):
        self.fake_runtime()
        result=access.run_connection(transport=object())
        self.assertEqual(result['status'],'verified_synthetic')
        self.assertFalse(result['live_model_verified'])

    def test_chatgpt_plan_requires_own_host_token_before_launch(self):
        with patch.object(access.sandbox, 'probe_network_isolation') as probe:
            result = access.run_connection(auth_mode='chatgpt_plan')
        self.assertEqual(result['blocker'], 'missing_host_chatgpt_access_token')
        self.assertEqual(result['auth_mode'], 'chatgpt_plan')
        self.assertFalse(result['live_model_verified'])
        probe.assert_not_called()

    def test_chatgpt_plan_token_stays_in_host_broker(self):
        self.fake_runtime()
        result = access.run_connection(api_key='own-app-access-token', auth_mode='chatgpt_plan')
        self.assertEqual(result['status'], 'verified_live')
        self.assertEqual(result['auth_mode'], 'chatgpt_plan')
        self.assertEqual(FakeBroker.last['auth_mode'], 'chatgpt_plan')
        self.assertEqual(FakeBroker.last['api_key'], 'own-app-access-token')
        self.assertNotIn('own-app-access-token', repr(self.envs))
        self.assertNotIn('own-app-access-token', json.dumps(result))
        self.assertEqual(self.envs[-1][access.CAPABILITY_ENV], FakeBroker.token)
        self.assertFalse(result['app_campaign_ready'])

    def test_invalid_auth_mode_fails_before_launch(self):
        with patch.object(access.sandbox, 'probe_network_isolation') as probe, \
                self.assertRaises(ValueError):
            access.run_connection(api_key='own-app-access-token', auth_mode='chatgpt')
        probe.assert_not_called()

    def test_marker_without_completed_upstream_is_not_success(self):
        self.fake_runtime()
        with patch.object(FakeBroker,'completed',0):
            result=access.run_connection(transport=object())
        self.assertEqual(result['status'],'error')

    def test_tool_action_invalidates_connection_only_smoke(self):
        self.fake_runtime(stdout(action='command_execution'))
        self.assertEqual(access.run_connection(transport=object())['status'],'error')

    def test_marker_must_be_inside_the_completed_turn(self):
        events = stdout().splitlines()
        for output in ('\n'.join([events[0], events[2], events[1], events[3]]),
                       '\n'.join([events[0], events[3], events[1], events[2]])):
            with self.subTest(output=output):
                self.fake_runtime(output)
                result = access.run_connection(transport=object())
                self.assertEqual(result['status'], 'error')
                self.assertGreater(result['runtime']['turns']['protocol_errors'], 0)

    def test_tool_updates_and_malformed_item_events_are_not_ignored(self):
        for event in ({'type':'item.updated','item':{'type':'command_execution'}},
                      {'type':'item.updated','item':None},
                      {'type':'item.completed','item':{'type':'agent_message','text':123}},
                      {'type':'item.future','item':{'type':'agent_message'}},
                      {'type':None}):
            with self.subTest(event=event):
                output = stdout().replace('{"type": "turn.completed"',
                    json.dumps(event) + '\n{"type": "turn.completed"')
                self.fake_runtime(output)
                self.assertEqual(access.run_connection(transport=object())['status'], 'error')

    def test_nonfatal_metadata_warning_before_turn_remains_supported(self):
        warning = {'type':'item.completed','item':{'type':'error','message':'metadata fallback'}}
        self.fake_runtime(json.dumps(warning) + '\n' + stdout())
        self.assertEqual(access.run_connection(transport=object())['status'], 'verified_synthetic')

    def test_terminal_error_missing_completion_or_invalid_json_rejects_marker(self):
        variants = [
            stdout().replace('turn.completed', 'turn.failed'),
            '\n'.join(stdout().splitlines()[:-1]),
            'invalid-json\n' + stdout(),
            stdout() + '\n' + json.dumps({'type':'error','message':'synthetic failure'}),
            stdout() + '\n' + json.dumps({'type':'item.completed',
                                         'item':{'type':'error','message':'late error'}}),
        ]
        for output in variants:
            with self.subTest(output=output), patch.object(access,'Broker',FakeBroker):
                self.fake_runtime(output)
                self.assertEqual(access.run_connection(transport=object())['status'],'error')

    def test_process_cannot_forward_callers_piped_stdin(self):
        child = "import sys; print(repr(sys.stdin.read()))"
        code = ("import os,sys; from piengine.sandbox import run_process; "
                f"r=run_process([sys.executable,'-c',{child!r}],cwd=os.getcwd(),env=dict(os.environ),timeout=3); "
                "print(r.stdout.strip())")
        result = subprocess.run([sys.executable,'-B','-c',code],
                                input='synthetic-private-stdin',text=True,capture_output=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),"''")

    def test_policy_retains_internal_sandbox_and_never_bypasses(self):
        command=access.command_for('/codex','model','http://127.0.0.1:5432/v1')
        self.assertNotIn('--dangerously-bypass-approvals-and-sandbox',command)
        self.assertEqual(command[command.index('--sandbox')+1],'read-only')
        self.assertIn('--ignore-user-config',command)
        self.assertIn('--ignore-rules',command)
        self.assertIn('--no-daemon',command)
        self.assertIn('project_root_markers=[]',command)
        self.assertNotIn('OPENAI_API_KEY',' '.join(command))
        self.assertEqual(command[-1],access.PROMPT)

    def test_key_loader_does_not_execute_or_import_other_env(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{},clear=True):
            path=Path(directory)/'.env'
            path.write_text("OTHER_TOKEN=hidden\nexport OPENAI_API_KEY='literal-$(uname)'\n")
            self.assertEqual(access.load_host_key(path),'literal-$(uname)')
            self.assertNotIn('OTHER_TOKEN',os.environ)

    def test_private_atomic_result_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'report.json'
            access.save_report(path,{'status':'blocked'})
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(json.loads(path.read_text()),{'status':'blocked'})
            self.assertEqual(list(Path(directory).glob('.access-*')),[])


if __name__=='__main__':
    unittest.main()
