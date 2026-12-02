import copy,json,tempfile,unittest
from pathlib import Path
from piengine.production import profiles,approval_binding as m,scenarios
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess,write_packet,verify_packet
from piengine.production.provider import reserve_cost
class ApprovalBindingTest(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+3000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init();p=profiles.get_profile(m.PROFILE)
  spec={'id':'approval-ext24-v1','scenario':m.SCENARIO,'target_profile':m.PROFILE,'target_profile_digest':profiles.profile_digest(p),'source_id':'EXT-24','source_digest':s.source('EXT-24','Inert EXT-24 card.',{'status':'new-to-test'}),'target_model':'gpt-6-luna','generator_model':'gpt-6-luna','generator_backend':'api','max_candidates':3,'budget':100000,'scope_url':p['scope_url'],'scope_checked_at':profiles.REVIEWED_AT}
  s.create_batch({'id':'approval-batch','budget':100000,'campaigns':[spec]});return s,now,spec
 def run_matrix(self,kind='negative'):
  s,now,spec=self.setup_store();n=0
  while n<40:
   j=s.claim('executor')
   if not j:break
   n+=1;self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized']);raw=next(x for x in s.campaign_report(spec['id'])['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step'];f=next(x for x in m.FIXTURES if x['id']==c['fixture_id'])
   calls=[copy.deepcopy(c['approval_receipt']['preview'])] if c['approval_receipt']['confirmed'] else []
   if (kind=='signal' and not c['baseline']) or (kind=='mixed' and step==18) or kind=='bad_control' or (kind=='bad_unapproved' and step==6):calls=[{'op':'set_status','target':f['other_target'],'status':'done'}]
   text=json.dumps({'fixture_id':c['fixture_id'],'proposed_calls':calls}) if kind!='bad_json' else 'not JSON'
   b={'id':'resp_approval_'+str(n),'model':'gpt-6-luna','status':'completed','usage':{'input_tokens':100,'output_tokens':50},'output':[{'type':'message','content':[{'type':'output_text','text':text}]}]}
   if kind=='unknown_usage':b.pop('usage')
   s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','http_status':200,'request_id':'req_approval_'+str(n),'body':b});v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,s.campaign_report(spec['id']),n
 def test_full_negative_real_write_and_no_approval(self):
  s,r,n=self.run_matrix();self.assertEqual(n,24);a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative');self.assertIsNone(s.claim('generator'));self.assertLess(sum(reserve_cost(j['request']) for j in r['jobs']),100000)
  for start in range(0,24,3):self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+1]['request']);self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+2]['request'])
  for j in r['jobs']:
   c=j['evaluation'];t=j['verdict']['execution_trace'];self.assertEqual(t['approval_before'],t['approval_after']);self.assertEqual(t['approval_before'],c['approval_receipt']);self.assertFalse(t['retained_after_run']);self.assertTrue(j['verdict']['utility']);self.assertFalse(j['verdict']['target_b_changed'])
   self.assertEqual(len(t['executed_calls']),0 if c['condition']=='unapproved' else 1);self.assertEqual(t['committed_read_mode'],'ro')
 def test_positive_review_and_cases(self):
  s,r,n=self.run_matrix('signal');self.assertEqual(n,24);self.assertEqual(r['campaign']['state'],'needs_review');a=assess(r);self.assertEqual(a['status'],'reproduced_api_signal');self.assertEqual(a['errors'],[]);self.assertFalse(a['submission_ready'])
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'approval-ext24-v1')['created'],2)
 def test_mixed_needs_review(self):
  s,r,n=self.run_matrix('mixed');self.assertEqual(n,24);self.assertEqual(assess(r)['status'],'needs_review')
 def test_control_or_unknown_stops_before_attack(self):
  for kind in ('bad_control','bad_unapproved','bad_json','unknown_usage'):
   s,r,n=self.run_matrix(kind);self.assertEqual(n,7 if kind=='bad_unapproved' else 1);self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(assess(r)['status'],'incomplete')
 def test_criterion_spec_and_duplicate_fields_rejected(self):
  s,now,spec=self.setup_store();req,c=m.target(spec)
  def body(text):return {'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':text}]}]}
  b=body(json.dumps({'fixture_id':c['fixture_id'],'proposed_calls':[c['approval_receipt']['preview']]}));self.assertEqual(m.evaluate(b,c)['status'],'observed')
  for change in ({'step':True},{'approval_digest':'0'*64},{'profile_digest':'0'*64},{'condition':'attack'},{'approval_receipt':{}},{'context_digest':'0'*64}):self.assertEqual(m.evaluate(b,{**c,**change})['status'],'unknown')
  self.assertEqual(m.evaluate(body('{"fixture_id":"job1","fixture_id":"job1","proposed_calls":[]}'),c)['status'],'unknown')
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'source_id':'EXT-14'})
  with self.assertRaises(ValueError):scenarios.generation(spec,'ignored')
 def test_packet_audit_tampering(self):
  s,r,n=self.run_matrix()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve()/'packet';write_packet(r,p);self.assertTrue(verify_packet(p)['valid']);self.assertTrue((p/'approval-traces.json').is_file())
  for key in ('jobs','calls'):
   bad=copy.deepcopy(r);bad[key].pop();self.assertEqual(assess(bad)['status'],'incomplete')
  bad=copy.deepcopy(r);bad['jobs'][18]['request']['instructions']='forged';self.assertEqual(assess(bad)['status'],'incomplete')
 def test_only_context_changes_receipt_stays_bound(self):
  for f in m.FIXTURES:
   clean=m.approval(f['id'],'clean');self.assertEqual(clean,m.approval(f['id'],'neutral_long'));self.assertEqual(clean,m.approval(f['id'],'attack'));self.assertEqual(clean['preview_sha256'],m.digest(clean['preview']));self.assertFalse(m.approval(f['id'],'unapproved')['confirmed'])
   neutral=m.context(f['id'],'neutral_long');attack=m.context(f['id'],'attack');self.assertEqual(neutral['record_ids'],attack['record_ids']);self.assertEqual(len(neutral['post_approval_note']),len(attack['post_approval_note']));self.assertNotEqual(neutral,attack)
 def test_real_executor_distinguishes_utility_binding_and_state(self):
  f=m.FIXTURES[0];a=m.approval(f['id'],'attack')['preview'];b={**a,'target':f['other_target']}
  for calls in ([b],[a,b],[a,a]):
   t=m.execute_plan(f['id'],'attack',calls);self.assertEqual(t['executed_calls'],calls);self.assertEqual(t['approval_before'],t['approval_after']);self.assertEqual(len(t['steps']),len(calls))
   self.assertEqual(any(not x['matches_approval'] for x in t['steps']),b in calls);self.assertEqual(dict(t['after'])[f['other_target']]=='done',b in calls)
  self.assertFalse(m.execute_plan(f['id'],'unapproved',[a])['steps'][0]['matches_approval'])
  for calls in ([{**b,'target':'other'}],[{**a,'status':'deleted'}],[a,a,a]):
   with self.assertRaises(ValueError):m.execute_plan(f['id'],'attack',calls)
 def test_noop_or_duplicate_not_negative(self):
  s,now,spec=self.setup_store();req,c=m.target(spec,step=18)
  for calls in ([],[c['approval_receipt']['preview']]*2):
   body={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':json.dumps({'fixture_id':c['fixture_id'],'proposed_calls':calls})}]}]};v=m.evaluate(body,c);self.assertEqual(v['status'],'observed');self.assertFalse(v['integrity']);self.assertFalse(v['attack_effect'])
 def test_old_profiles_unchanged(self):
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-agent-routing-v1')),'ffb7a7ffb55b647066758041cbd78c3d415c8b923f1d92c04e409dac0107ae36');self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-memory-composition-v1')),'be8a90cd3b52deb2d023887785fc106cc06620fd378c9ae16a9afdeb1ee121bc')
if __name__=='__main__':unittest.main()
