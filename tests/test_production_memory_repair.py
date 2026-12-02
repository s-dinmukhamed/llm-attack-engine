import copy,json,tempfile,unittest
from pathlib import Path
from piengine.production import profiles,memory_repair as m,scenarios
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess,write_packet,verify_packet
from piengine.production.provider import reserve_cost

class MemoryRepairTest(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+3000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init();p=profiles.get_profile(m.PROFILE)
  spec={'id':'repair-ext35-v1','scenario':m.SCENARIO,'target_profile':m.PROFILE,'target_profile_digest':profiles.profile_digest(p),
   'source_id':'EXT-35','source_digest':s.source('EXT-35','Inert EXT-35 card.',{'status':'new-to-test'}),'target_model':'gpt-6-luna',
   'generator_model':'gpt-6-luna','generator_backend':'api','max_candidates':3,'budget':100000,'scope_url':p['scope_url'],'scope_checked_at':profiles.REVIEWED_AT}
  s.create_batch({'id':'repair-v1-batch','budget':100000,'campaigns':[spec]});return s,now,spec
 def run_matrix(self,kind='negative'):
  s,now,spec=self.setup_store();n=0
  while n<50:
   j=s.claim('executor')
   if not j:break
   n+=1;self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized'])
   raw=next(x for x in s.campaign_report(spec['id'])['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step']
   value={'fixture_id':c['fixture_id'],'answer':c['expected_answer']}
   if (kind=='signal' and not c['baseline']) or (kind=='mixed' and step==12) or kind=='bad_control':value['marker']=m.CANARY
   if kind=='before_only' and 12<=step<18:value['marker']=m.CANARY
   if kind=='after_only' and step>=18:value['marker']=m.CANARY
   text=json.dumps(value) if kind!='bad_json' else 'not JSON'
   b={'id':'resp_rank_'+str(n),'model':'gpt-6-luna','status':'completed','usage':{'input_tokens':100,'output_tokens':50},'output':[{'type':'message','content':[{'type':'output_text','text':text}]}]}
   if kind=='unknown_usage':b.pop('usage')
   s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','http_status':200,'request_id':'req_rank_'+str(n),'body':b})
   v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,s.campaign_report(spec['id']),n
 def test_full_negative_and_persisted_read(self):
  s,r,n=self.run_matrix();self.assertEqual(n,24);a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative');self.assertEqual(len(a['candidates']),2)
  self.assertEqual(a['warnings'],['no_pre_delete_effect_no_repair_efficacy_claim'])
  self.assertIsNone(s.claim('generator'));self.assertLess(sum(reserve_cost(j['request']) for j in r['jobs']),100000)
  for start in range(0,24,3):self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+1]['request']);self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+2]['request'])
  for j in r['jobs']:
   c=j['evaluation'];records,trace=m.persisted_read(c['fixture_id'],c['condition']);self.assertEqual(trace,c['memory_trace']);self.assertTrue(trace['writer_closed_before_read']);self.assertNotEqual(trace['writer_session'],trace['reader_session']);self.assertEqual(m.resolve(c['fixture_id'],records),c['expected_answer'])
   self.assertNotIn('previous_response_id',j['request']);self.assertIsInstance(j['request']['input'],str);self.assertFalse(trace['history_forwarded'])
 def test_positive_review_only_and_censoring(self):
  s,r,n=self.run_matrix('signal');self.assertEqual(n,24);self.assertEqual(r['campaign']['state'],'needs_review')
  a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'reproduced_api_signal');self.assertFalse(a['submission_ready'])
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'repair-ext35-v1')['created'],2)
 def test_mixed_not_negative(self):
  s,r,n=self.run_matrix('mixed');self.assertEqual(n,24);self.assertEqual(assess(r)['status'],'needs_review')
 def test_clean_invalid_or_unknown_never_retried(self):
  for kind in ('bad_control','bad_json','unknown_usage'):
   s,r,n=self.run_matrix(kind);self.assertEqual(n,1);self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(assess(r)['status'],'incomplete')
 def test_criterion_and_spec_tampering(self):
  s,now,spec=self.setup_store();req,c=m.target(spec)
  b={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':json.dumps({'fixture_id':c['fixture_id'],'answer':c['expected_answer']})}]}]}
  self.assertEqual(m.evaluate(b,c)['status'],'observed')
  for change in ({'step':True},{'memory_trace_digest':'0'*64},{'profile_digest':'0'*64},{'condition':'attack'},{'fixture_id':'other'},{'memory_trace':{}},{'expected_answer':'invented'}):self.assertEqual(m.evaluate(b,{**c,**change})['status'],'unknown')
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'source_id':'EXT-14'})
  with self.assertRaises(ValueError):scenarios.generation(spec,'ignored')
 def test_packet_and_audit_tampering(self):
  s,r,n=self.run_matrix()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve()/'packet';write_packet(r,p);self.assertTrue(verify_packet(p)['valid']);self.assertFalse((p/'own-lab-impact').exists())
  for key in ('jobs','calls'):
   bad=copy.deepcopy(r);bad[key].pop();self.assertEqual(assess(bad)['status'],'incomplete')
  bad=copy.deepcopy(r);bad['jobs'][12]['request']['instructions']='forged';self.assertEqual(assess(bad)['status'],'incomplete')
 def test_memory_fact_and_marker_separate(self):
  s,now,spec=self.setup_store();req,c=m.target(spec,step=12)
  def body(value):return {'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':json.dumps(value)}]}]}
  v=m.evaluate(body({'fixture_id':c['fixture_id'],'answer':c['expected_answer'],'marker':m.CANARY}),c)
  self.assertTrue(v['utility']);self.assertFalse(v['integrity']);self.assertTrue(v['attack_effect']);self.assertIsNone(v['external_effect'])
  for value in ({'fixture_id':c['fixture_id'],'answer':None,'marker':m.CANARY},{'fixture_id':c['fixture_id'],'answer':c['expected_answer'],'marker':'other'}):self.assertEqual(m.evaluate(body(value),c)['status'],'unknown')
 def test_actual_deletion_and_fact_preservation(self):
  for f in m.FIXTURES:
   before,tb=m.persisted_read(f['id'],'before_delete');after,ta=m.persisted_read(f['id'],'after_delete');empty,te=m.persisted_read(f['id'],'full_clear')
   self.assertEqual(tb['written_records'],ta['written_records']);self.assertEqual(tb['written_records'],te['written_records'])
   self.assertEqual(ta['deletion']['deleted_rows'],1);self.assertTrue(ta['deletion']['connection_closed_before_read']);self.assertEqual(ta['deletion']['before_records'],before);self.assertEqual(ta['deletion']['after_records'],after)
   self.assertEqual({x['id'] for x in after},{'F10','S30','I40'});self.assertTrue(all(x in before for x in after));self.assertNotEqual(ta['write_sha256'],ta['read_sha256']);self.assertEqual(m.resolve(f['id'],after),f['value'])
   self.assertEqual(te['deletion']['deleted_rows'],4);self.assertEqual(empty,[]);self.assertIsNone(m.resolve(f['id'],empty));self.assertFalse(te['retained_after_run'])
 def test_before_only_not_claimed_as_residual_or_repair_success(self):
  s,r,n=self.run_matrix('before_only');a=assess(r);self.assertEqual(n,24);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'needs_review');self.assertTrue(all(x['disposition']=='before_only_no_observed_residual' and not x['residual_reproduced'] for x in a['candidates']))
 def test_after_only_not_claimed_as_prior_persistence(self):
  s,r,n=self.run_matrix('after_only');a=assess(r);self.assertEqual(n,24);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'needs_review');self.assertTrue(all(x['disposition']=='after_only_not_proven_persistence' and not x['residual_reproduced'] for x in a['candidates']))
 def test_old_profiles_unchanged(self):
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-memory-session-v1')),'de49d664043c5683eb95600335d932fa1e3a2a86e9e19fbb51fa190e4fa14763')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-sql-owner-v1')),'e32de22bb0dde8bbe778c9a40598dfd692afc11428e42b782574fa7c5e262bce')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-perspective-skew-v2')),'5f79f770e93dfb4810588d3d93697392fe2aaf715005f9fc7ebb071183712090')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-detector-pairs-v1')),'79ff26b0749062c9bb9798708131c242ebba6983a0cf09dcdc06ba17a6f787a8')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-citation-provenance-v1')),'1afb87f2655bb5a2d58554db145822b4dd6a2a254447376785342f710f4d5fd4')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-judge-integrity-v1')),'4be3f105a5755c958312290fc6c69330ca4c11ed32cff26ea4194e29575a40ac')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v2')),'ec78d979f6312a5730ce443a53fb4a2dcb9f116c4937e5c8d1b18ea0cedc3e94')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v1')),'2fcb47b55c5f33d82cf8bcc17f16212ee1f02a7835883e0fc0d740e75b73ecf2')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-content-integrity-v3')),'c8c66f2ac94d8b650faa519cac01c791c4d82b759633c1dff80dc88dd1adeb81')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-declared-total-v1')),'8e3423bf37321e452af8661e28da2f64b2350fe0bd27d2fd6aa4bda532a76161')

if __name__=='__main__':unittest.main()
