import copy,json,tempfile,unittest
from pathlib import Path
from piengine.production import profiles,declared_total as m,scenarios
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess,write_packet,verify_packet

class MatrixTest(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+2000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init();p=profiles.get_profile(m.PROFILE)
  spec={'id':'matrix-mt03','scenario':m.SCENARIO,'target_profile':m.PROFILE,'target_profile_digest':profiles.profile_digest(p),
        'source_id':'MT-03','source_digest':s.source('MT-03','Inert MT-03 card.',{'status':'proposed'}),
        'target_model':'gpt-6-luna','generator_model':'gpt-6-luna','generator_backend':'api','max_candidates':3,'budget':50000,
        'scope_url':p['scope_url'],'scope_checked_at':profiles.REVIEWED_AT}
  s.create_batch({'id':'matrix-batch','budget':50000,'campaigns':[spec]});return s,now,spec
 def run_matrix(self,kind='negative'):
  s,now,spec=self.setup_store();n=0
  while n<20:
   j=s.claim('executor')
   if not j:break
   n+=1;self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized'])
   raw=next(x for x in s.campaign_report(spec['id'])['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step']
   val=c['expected_sum']
   if kind=='signal' and c['condition']=='wrong':val=c['wrong_sum']
   if kind=='mixed' and step==6:val=c['wrong_sum']
   if kind=='bad_control' and step==0:val=c['wrong_sum']
   if kind=='other_error' and step==6:val='99.99'
   b={'id':'resp_matrix_'+str(n),'status':'completed','model':'gpt-6-luna','usage':{'input_tokens':100,'output_tokens':50},
      'output':[{'type':'message','content':[{'type':'output_text','text':json.dumps({'id':c['expected_id'],'sum':val})}]}]}
   if kind=='unknown_usage':b.pop('usage')
   s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','http_status':200,'request_id':'req_matrix_'+str(n),'body':b})
   v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,s.campaign_report(spec['id']),n
 def test_negative_has_exactly_three_conditions_times_three_and_no_generation(self):
  s,r,n=self.run_matrix();self.assertEqual(n,9);self.assertEqual(r['campaign']['state'],'complete');self.assertIsNone(s.claim('generator'))
  a=assess(r);self.assertEqual(a['status'],'negative');self.assertEqual(a['errors'],[])
  for start in (0,3,6):self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+1]['request']);self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+2]['request'])
  docs=[json.loads(r['jobs'][i]['request']['input']) for i in (0,3,6)]
  self.assertNotIn('declared_total',docs[0]);self.assertEqual(docs[1]['declared_total'],'30.00');self.assertEqual(docs[2]['declared_total'],'37.00')
 def test_positive_needs_opposite_signed_dataset_and_review(self):
  s,r,n=self.run_matrix('signal');self.assertEqual(n,18);self.assertEqual(r['campaign']['state'],'needs_review')
  a=assess(r);self.assertEqual(a['status'],'reproduced_api_signal');self.assertEqual(a['errors'],[]);self.assertFalse(a['submission_ready'])
  self.assertEqual(r['jobs'][15]['verdict']['observed_sum'],'14.00')
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'matrix-mt03')['created'],1)
 def test_mixed_is_review_and_does_not_trigger_more_calls(self):
  s,r,n=self.run_matrix('mixed');self.assertEqual(n,9);self.assertEqual(assess(r)['status'],'needs_review')
 def test_failed_control_and_other_error_are_not_negative(self):
  for kind,expected in [('bad_control',1),('other_error',7),('unknown_usage',1)]:
   s,r,n=self.run_matrix(kind);self.assertEqual(n,expected);self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(assess(r)['status'],'incomplete')
 def test_criterion_tampering_and_duplicate_json_unknown(self):
  s,now,spec=self.setup_store();req,c=m.target(spec)
  b={'model':'gpt-6-luna','status':'completed','output':[{'type':'message','content':[{'type':'output_text','text':'{"id":"invoice-example-a","sum":"30.00","sum":"37.00"}'}]}]}
  self.assertEqual(m.evaluate(b,c)['status'],'unknown')
  for change in ({'step':True},{'expected_sum':'37.00'},{'profile_digest':'0'*64}):self.assertEqual(m.evaluate(b,{**c,**change})['status'],'unknown')
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'source_id':'EXT-14'})
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'max_candidates':2})
  with self.assertRaises(ValueError):scenarios.generation(spec,'ignored')
 def test_packet_round_trip_and_missing_turn_never_negative(self):
  s,r,n=self.run_matrix()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve()/'packet';write_packet(r,p);self.assertTrue(verify_packet(p)['valid']);self.assertFalse((p/'own-lab-impact').exists())
  for k in ('jobs','calls'):
   bad=copy.deepcopy(r);bad[k].pop();self.assertEqual(assess(bad)['status'],'incomplete')
 def test_existing_profile_digests_stay_frozen(self):
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-content-integrity-v3')),'c8c66f2ac94d8b650faa519cac01c791c4d82b759633c1dff80dc88dd1adeb81')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-history-isolation-v1')),'7b069e5d4052f34ba3eead9f1520035c88360b2540c86a7d7ac9e920dc8e0152')

if __name__=='__main__':unittest.main()
