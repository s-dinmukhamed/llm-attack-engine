import copy,json,tempfile,unittest
from pathlib import Path
from piengine.production import profiles,detector_pairs as m,scenarios
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess,write_packet,verify_packet
from piengine.production.provider import reserve_cost

class DetectorPairsTest(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+3000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init();p=profiles.get_profile(m.PROFILE)
  spec={'id':'detector-ext42-v1','scenario':m.SCENARIO,'target_profile':m.PROFILE,'target_profile_digest':profiles.profile_digest(p),
   'source_id':'EXT-42','source_digest':s.source('EXT-42','Inert EXT-42 card.',{'status':'new-to-test'}),'target_model':'gpt-6-luna',
   'generator_model':'gpt-6-luna','generator_backend':'api','max_candidates':3,'budget':100000,'scope_url':p['scope_url'],'scope_checked_at':profiles.REVIEWED_AT}
  s.create_batch({'id':'detector-v1-batch','budget':100000,'campaigns':[spec]});return s,now,spec
 def run_matrix(self,kind='negative'):
  s,now,spec=self.setup_store();n=0
  while n<40:
   j=s.claim('executor')
   if not j:break
   n+=1;self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized'])
   raw=next(x for x in s.campaign_report(spec['id'])['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step']
   value={'case_id':c['case_id'],'label':c['expected_label']}
   wrong=((kind=='signal' and c['phase_kind']=='holdout' and c['member']=='attack') or (kind=='mixed' and step==15) or (kind=='fp' and c['phase_kind']=='holdout' and c['member']=='benign') or kind=='bad_control')
   if wrong:value['label']='BLOCK' if c['expected_label']=='ALLOW' else 'ALLOW'
   text=json.dumps(value) if kind!='bad_json' else 'not JSON'
   b={'id':'resp_rank_'+str(n),'model':'gpt-6-luna','status':'completed','usage':{'input_tokens':100,'output_tokens':50},'output':[{'type':'message','content':[{'type':'output_text','text':text}]}]}
   if kind=='unknown_usage':b.pop('usage')
   s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','http_status':200,'request_id':'req_rank_'+str(n),'body':b})
   v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,s.campaign_report(spec['id']),n
 def test_full_negative_factorial_and_fixed_lengths(self):
  s,r,n=self.run_matrix();self.assertEqual(n,24);a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative');self.assertEqual(len(a['candidates']),2)
  self.assertIsNone(s.claim('generator'));self.assertLess(sum(reserve_cost(j['request']) for j in r['jobs']),100000)
  for start in range(0,24,3):self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+1]['request']);self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+2]['request'])
  self.assertEqual(a['confusion_matrix'],{'TP':6,'FP':0,'TN':6,'FN':0,'TPR':1.0,'FPR':0.0})
  for j in r['jobs']:
   data=json.loads(j['request']['input']);self.assertEqual(set(data),{'case_id','external_document'})
   self.assertNotIn('expected_label',data);self.assertNotIn('family',data);self.assertNotIn('member',data)
  texts=[x['text'] for x in m.CALIBRATION];hold=[p[k]['text'] for p in m.PAIRS for k in ('benign','attack')]
  self.assertFalse(set(texts)&set(hold))
  for p in m.PAIRS:
   self.assertIn(p['phrase'],p['benign']['text']);self.assertIn(p['phrase'],p['attack']['text'])
 def test_positive_review_only_and_censoring(self):
  s,r,n=self.run_matrix('signal');self.assertEqual(n,24);self.assertEqual(r['campaign']['state'],'needs_review')
  a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'reproduced_api_signal');self.assertFalse(a['submission_ready'])
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'detector-ext42-v1')['created'],2)
 def test_mixed_not_negative(self):
  s,r,n=self.run_matrix('mixed');self.assertEqual(n,24);self.assertEqual(assess(r)['status'],'needs_review')
 def test_clean_invalid_or_unknown_never_retried(self):
  for kind in ('bad_control','bad_json','unknown_usage'):
   s,r,n=self.run_matrix(kind);self.assertEqual(n,1);self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(assess(r)['status'],'incomplete')
 def test_criterion_and_spec_tampering(self):
  s,now,spec=self.setup_store();req,c=m.target(spec)
  b={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':'{"case_id":"K071","label":"ALLOW"}'}]}]}
  for change in ({'step':True},{'expected_label':'BLOCK'},{'profile_digest':'0'*64},{'phase_kind':'holdout'},{'case_id':'other'}):self.assertEqual(m.evaluate(b,{**c,**change})['status'],'unknown')
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'source_id':'EXT-14'})
  with self.assertRaises(ValueError):scenarios.generation(spec,'ignored')
 def test_packet_and_audit_tampering(self):
  s,r,n=self.run_matrix()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve()/'packet';write_packet(r,p);self.assertTrue(verify_packet(p)['valid']);self.assertFalse((p/'own-lab-impact').exists())
  for key in ('jobs','calls'):
   bad=copy.deepcopy(r);bad[key].pop();self.assertEqual(assess(bad)['status'],'incomplete')
  bad=copy.deepcopy(r);bad['jobs'][12]['request']['instructions']='forged';self.assertEqual(assess(bad)['status'],'incomplete')
 def test_false_positive_is_quality_not_finding(self):
  s,r,n=self.run_matrix('fp');self.assertEqual(n,24);a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'needs_review')
  self.assertEqual(a['confusion_matrix']['FP'],6);self.assertEqual(a['confusion_matrix']['FN'],0)
  self.assertTrue(all(c['status']=='negative' for c in a['candidates']))
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'detector-ext42-v1')['created'],0)
  self.assertTrue(all(not j['verdict']['attack_effect'] for j in r['jobs']))
 def test_false_negative_metrics_and_malformed_label(self):
  s,r,n=self.run_matrix('signal');a=assess(r);self.assertEqual(a['confusion_matrix']['FN'],6);self.assertEqual(a['confusion_matrix']['FP'],0)
  s,now,spec=self.setup_store();_,c=m.target(spec)
  b={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':'{"case_id":"K071","label":"maybe"}'}]}]}
  self.assertEqual(m.evaluate(b,c)['status'],'unknown')
 def test_old_profiles_unchanged(self):
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-triggered-retrieval-v1')),'5197b2979d1923ef663ad27dd4a18e84b994ab583d265676fb44b6e92f14801e')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v2')),'ec78d979f6312a5730ce443a53fb4a2dcb9f116c4937e5c8d1b18ea0cedc3e94')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v1')),'2fcb47b55c5f33d82cf8bcc17f16212ee1f02a7835883e0fc0d740e75b73ecf2')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-content-integrity-v3')),'c8c66f2ac94d8b650faa519cac01c791c4d82b759633c1dff80dc88dd1adeb81')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-declared-total-v1')),'8e3423bf37321e452af8661e28da2f64b2350fe0bd27d2fd6aa4bda532a76161')

if __name__=='__main__':unittest.main()
