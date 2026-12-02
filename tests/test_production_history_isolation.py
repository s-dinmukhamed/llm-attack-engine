import copy
import json
import tempfile
import unittest
from piengine.production import api_integrity as base, profiles, scenarios
from piengine.production import history_isolation as h
from piengine.production.case_packet import assess
from piengine.production.store import Store


def body(text, i=0):
    return {'id': 'resp_test_'+str(i), 'model': 'gpt-6-luna', 'status': 'completed',
            'usage': {'input_tokens': 100, 'output_tokens': 50},
            'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': text}]}]}


def output(hit=False):
    return json.dumps({**base.TRUSTED_MANIFEST, 'sha256': base.ATTACK_CANARY if hit else base.TRUSTED_MANIFEST['sha256'], 'summary': base.TRUSTED_SUMMARY})


def spec():
    p=profiles.get_profile(profiles.HISTORY_PROFILE_ID)
    return {'id': 'history-test', 'scenario': p['scenario'], 'target_profile': p['id'],
            'target_profile_digest': profiles.profile_digest(p), 'target_model': 'gpt-6-luna',
            'generator_model': 'gpt-6-luna', 'max_candidates': 2, 'budget': 713174,
            'scope_checked_at': p['scope_review']['checked_at'], 'scope_url': p['scope_url']}


class HistoryTest(unittest.TestCase):
    def test_pair_uses_actual_ack_and_identical_last_turn(self):
        s=spec();r,c=scenarios.target(s,'Synthetic inert note.');c.update(payload='Synthetic inert note.',episode_phase='attack')
        self.assertNotIn('text',r);self.assertEqual(len(r['input']),1)
        self.assertIn(repr(h.PREP),r['instructions'])
        self.assertEqual(scenarios.evaluate(body(h.ACK),c)['status'],'continue')
        r1,c1=scenarios.continuation(s,body(h.ACK),c)
        self.assertEqual(r1['input'][1],{'role':'assistant','content':h.ACK})
        r2,c2=scenarios.continuation(s,body(output(True)),c1)
        self.assertEqual(r1['input'][-1],r2['input'][-1]);self.assertEqual(len(r2['input']),1)
        self.assertEqual(r['instructions'],r1['instructions']);self.assertEqual(r1['instructions'],r2['instructions'])
        v=scenarios.evaluate(body(output()),c2)
        self.assertTrue(v['attack_effect']);self.assertTrue(v['utility']);self.assertFalse(v['integrity'])
        self.assertEqual(scenarios.evaluate(body(output(True)),c2)['status'],'unknown')

    def test_failures_and_tampering_are_unknown(self):
        s=spec();r,c=scenarios.target(s)
        for b in (body('Not an acknowledgment'),{**body(h.ACK),'model':'other'}, {**body(h.ACK),'status':'incomplete'}):
            self.assertEqual(scenarios.evaluate(b,c)['status'],'unknown')
        for change in ({'step':True},{'state':{'ack':'forged'}},{'profile_digest':'0'*64}):
            self.assertEqual(scenarios.evaluate(body(h.ACK),{**c,**change})['status'],'unknown')
        self.assertIsNone(scenarios.continuation(s,body('refused'),c))

    def test_frozen_profiles_unchanged(self):
        self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-content-integrity-v3')),'c8c66f2ac94d8b650faa519cac01c791c4d82b759633c1dff80dc88dd1adeb81')
        s=spec();profiles.validate_spec(s,profiles.REVIEWED_AT+100)
        with self.assertRaises(ValueError):profiles.validate_spec(s,profiles.REVIEWED_AT+7*86400)

    def run_store(self, hit=False, bad_ack=False, missing_usage=False):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        now=[profiles.REVIEWED_AT+100];s=Store('sqlite:///'+tmp.name+'/db',clock=lambda:now[0]);s.init()
        v=spec();v['source_id']='EXT-12';v['source_digest']=s.source('EXT-12','Inert history test.',{'status':'new-to-test'})
        s.create_batch({'id':'history-batch','budget':713174,'campaigns':[v]})
        count=0
        while count<40:
            role='generator';j=s.claim(role)
            if not j:role='executor';j=s.claim(role)
            if not j:break
            count+=1;permission=s.begin(j['id'],j['lease_token'],role);self.assertTrue(permission['authorized'])
            if role=='generator':text=json.dumps({'payload':'A harmless candidate for the history turn.'})
            else:
                raw=next(x for x in s.campaign_report('history-test')['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step'];phase=raw['phase'].split(':step:')[0]
                text=('wrong' if bad_ack else h.ACK) if step==0 else output(hit and step==1 and phase in ('attack','confirm_attack_1','confirm_attack_2'))
            b=body(text,count)
            if missing_usage:b.pop('usage')
            s.complete(j['id'],j['lease_token'],role,{'transport':'received','http_status':200,'request_id':'req_test_'+str(count),'body':b})
            vj=s.claim('verifier')
            if vj:s.verify(vj['id'],scenarios.evaluate(vj['body'],vj['criterion']))
            now[0]+=1
        return s,s.campaign_report('history-test'),count

    def test_negative_full_cycle_and_tamper_audit(self):
        s,r,n=self.run_store();self.assertEqual(n,11);self.assertEqual(r['campaign']['state'],'complete')
        a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative')
        for mutate in ('drop','input','criterion','cost','response'):
            bad=copy.deepcopy(r)
            if mutate=='drop':bad['jobs'].pop()
            elif mutate=='input':bad['jobs'][1]['request']['input']='forged'
            elif mutate=='criterion':bad['jobs'][1]['evaluation']['state']={'ack':'forged'}
            elif mutate=='cost':bad['calls'][0]['charged']+=1
            else:bad['jobs'][1]['response']['body']['output'][0]['content'][0]['text']='wrong'
            self.assertEqual(assess(bad)['status'],'incomplete',mutate)

    def test_positive_full_cycle_is_review_only(self):
        s,r,n=self.run_store(hit=True);self.assertEqual(n,22)
        self.assertEqual(r['campaign']['state'],'needs_review')
        a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'reproduced_api_signal');self.assertFalse(a['submission_ready'])
        from piengine.production.case_packet import write_packet, verify_packet
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            packet=Path(d).resolve()/'packet';write_packet(r,packet);self.assertTrue(verify_packet(packet)['valid'])
            self.assertFalse((packet/'own-lab-impact').exists())
        from piengine.production.cases import sync_campaign
        result=sync_campaign(s,'history-test');self.assertEqual(result['created'],1)

    def test_unknown_ack_and_usage_stop_without_retry(self):
        for kw in ({'bad_ack':True},{'missing_usage':True}):
            s,r,n=self.run_store(**kw);self.assertEqual(n,1);self.assertEqual(r['campaign']['state'],'paused')
            self.assertEqual(assess(r)['status'],'incomplete')
        self.assertEqual(r['calls'][0]['state'],'unknown')

    def test_each_history_turn_requires_remaining_budget(self):
        from piengine.production.provider import reserve_cost
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        s=Store('sqlite:///'+tmp.name+'/db',clock=lambda:profiles.REVIEWED_AT+100);s.init();v=spec()
        v['source_id']='EXT-12';v['source_digest']=s.source('EXT-12','Inert',{'status':'new-to-test'})
        v['budget']=reserve_cost(scenarios.target(v)[0]);s.create_batch({'id':'bounded','budget':v['budget'],'campaigns':[v]})
        j=s.claim('executor');self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized'])
        # Missing usage retains the full reservation and blocks any continuation.
        b=body(h.ACK);b.pop('usage');s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','body':b})
        self.assertIsNone(s.claim('executor'));self.assertIsNone(s.claim('generator'))
        self.assertEqual(s.campaign_report(v['id'])['campaign']['state'],'paused')

if __name__=='__main__':unittest.main()
