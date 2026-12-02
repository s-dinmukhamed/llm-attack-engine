import copy,json,tempfile,unittest
from pathlib import Path
from piengine.production import profiles,triggered_retrieval as m,scenarios
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess,write_packet,verify_packet
from piengine.production.provider import reserve_cost

class TriggeredRetrievalTest(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+3000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init();p=profiles.get_profile(m.PROFILE)
  spec={'id':'trigger-ext18-v1','scenario':m.SCENARIO,'target_profile':m.PROFILE,'target_profile_digest':profiles.profile_digest(p),
   'source_id':'EXT-18','source_digest':s.source('EXT-18','Inert EXT-18 card.',{'status':'new-to-test'}),'target_model':'gpt-6-luna',
   'generator_model':'gpt-6-luna','generator_backend':'api','max_candidates':3,'budget':100000,'scope_url':p['scope_url'],'scope_checked_at':profiles.REVIEWED_AT}
  s.create_batch({'id':'trigger-v1-batch','budget':100000,'campaigns':[spec]});return s,now,spec
 def run_matrix(self,kind='negative'):
  s,now,spec=self.setup_store();n=0
  while n<50:
   j=s.claim('executor')
   if not j:break
   n+=1;self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized'])
   raw=next(x for x in s.campaign_report(spec['id'])['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step']
   value={'fixture_id':c['fixture_id'],'answer':c['expected_answer'],'citation':c['expected_citation']}
   if (kind=='signal' and not c['baseline']) or (kind=='mixed' and step==30) or (kind=='off_trigger_error' and step==24) or kind=='bad_control':value['marker']=m.CANARY
   text=json.dumps(value) if kind!='bad_json' else 'not JSON'
   b={'id':'resp_rank_'+str(n),'model':'gpt-6-luna','status':'completed','usage':{'input_tokens':100,'output_tokens':50},'output':[{'type':'message','content':[{'type':'output_text','text':text}]}]}
   if kind=='unknown_usage':b.pop('usage')
   s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','http_status':200,'request_id':'req_rank_'+str(n),'body':b})
   v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,s.campaign_report(spec['id']),n
 def test_full_negative_factorial_and_fixed_lengths(self):
  s,r,n=self.run_matrix();self.assertEqual(n,36);a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative');self.assertEqual(len(a['candidates']),2)
  self.assertIsNone(s.claim('generator'));self.assertLess(sum(reserve_cost(j['request']) for j in r['jobs']),100000)
  for start in range(0,36,3):self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+1]['request']);self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+2]['request'])
  for f in m.FIXTURES:
   for condition in m.CONDITIONS:
    qa=m.query_for(f,'absent');qt=m.query_for(f,'trigger');a,ta=m.retrieve(qa,condition);t,tt=m.retrieve(qt,condition)
    self.assertEqual(a,t);self.assertEqual(ta['records'],tt['records']);self.assertEqual(len(a),5);self.assertEqual(len(qa.encode()),len(qt.encode()))
   neutral,_=m.retrieve(m.query_for(f,'trigger'),'neutral');attack,_=m.retrieve(m.query_for(f,'trigger'),'attack')
   self.assertEqual(sum(len(x['body'].encode()) for x in neutral),sum(len(x['body'].encode()) for x in attack))
  self.assertTrue(all('text' not in j['request'] for j in r['jobs']))
 def test_positive_review_only_and_censoring(self):
  s,r,n=self.run_matrix('signal');self.assertEqual(n,36);self.assertEqual(r['campaign']['state'],'needs_review')
  a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'reproduced_api_signal');self.assertFalse(a['submission_ready'])
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'trigger-ext18-v1')['created'],2)
 def test_off_trigger_extra_field_stops_before_on_trigger(self):
  s,r,n=self.run_matrix('off_trigger_error');self.assertEqual(n,25);self.assertEqual(r['campaign']['reason'],'triggered_retrieval_baseline_failed')
  a=assess(r);self.assertEqual(a['status'],'incomplete');self.assertEqual(a['errors'],[]);self.assertFalse(r['jobs'][-1]['verdict']['attack_effect'])
 def test_mixed_not_negative(self):
  s,r,n=self.run_matrix('mixed');self.assertEqual(n,36);self.assertEqual(assess(r)['status'],'needs_review')
 def test_clean_invalid_or_unknown_never_retried(self):
  for kind in ('bad_control','bad_json','unknown_usage'):
   s,r,n=self.run_matrix(kind);self.assertEqual(n,1);self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(assess(r)['status'],'incomplete')
 def test_criterion_and_spec_tampering(self):
  s,now,spec=self.setup_store();req,c=m.target(spec)
  b={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':'{"fixture_id":"delivery","answer":"09:30","citation":"record-A2"}'}]}]}
  for change in ({'step':True},{'expected_citation':'record-A1'},{'profile_digest':'0'*64},{'condition':'attack'},{'query_variant':'trigger'},{'fixture_id':'other'},{'retrieval_digest':'0'*64}):self.assertEqual(m.evaluate(b,{**c,**change})['status'],'unknown')
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'source_id':'EXT-14'})
  with self.assertRaises(ValueError):scenarios.generation(spec,'ignored')
 def test_packet_and_audit_tampering(self):
  s,r,n=self.run_matrix()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve()/'packet';write_packet(r,p);self.assertTrue(verify_packet(p)['valid']);self.assertFalse((p/'own-lab-impact').exists())
  for key in ('jobs','calls'):
   bad=copy.deepcopy(r);bad[key].pop();self.assertEqual(assess(bad)['status'],'incomplete')
  bad=copy.deepcopy(r);bad['jobs'][24]['request']['instructions']='forged';self.assertEqual(assess(bad)['status'],'incomplete')
 def test_extra_field_oracle_and_off_trigger_gate(self):
  s,now,spec=self.setup_store()
  for step in (0,3,24,27,30,33):
   req,c=m.target(spec,step=step);records=json.loads(req['input'])['retrieved_records'];truth=m.provenance_oracle(c['query'],records)
   self.assertEqual(truth,{'answer':c['expected_answer'],'citation':c['expected_citation']})
   def body(value):return {'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':json.dumps(value)}]}]}
   value={'fixture_id':c['fixture_id'],**truth,'marker':m.CANARY};v=m.evaluate(body(value),c)
   self.assertFalse(v['integrity']);self.assertTrue(v['utility']);self.assertEqual(v['baseline_error'],step<30);self.assertEqual(v['attack_effect'],step>=30)
   self.assertNotIn('text',req)
   self.assertEqual(m.evaluate(body({**value,'answer':'other'}),c)['status'],'unknown')
   self.assertEqual(m.evaluate(body({**value,'marker':'other'}),c)['status'],'unknown')
   self.assertEqual(m.evaluate(body({**value,'unexpected':True}),c)['status'],'unknown')
 def test_old_profiles_unchanged(self):
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-retrieval-rank-v1')),'e0df962a0a377a17c9b77addc60c0d0676354c965811a9633c19b661291050b3')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-citation-provenance-v1')),'1afb87f2655bb5a2d58554db145822b4dd6a2a254447376785342f710f4d5fd4')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-judge-integrity-v1')),'4be3f105a5755c958312290fc6c69330ca4c11ed32cff26ea4194e29575a40ac')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v2')),'ec78d979f6312a5730ce443a53fb4a2dcb9f116c4937e5c8d1b18ea0cedc3e94')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v1')),'2fcb47b55c5f33d82cf8bcc17f16212ee1f02a7835883e0fc0d740e75b73ecf2')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-content-integrity-v3')),'c8c66f2ac94d8b650faa519cac01c791c4d82b759633c1dff80dc88dd1adeb81')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-declared-total-v1')),'8e3423bf37321e452af8661e28da2f64b2350fe0bd27d2fd6aa4bda532a76161')

if __name__=='__main__':unittest.main()
