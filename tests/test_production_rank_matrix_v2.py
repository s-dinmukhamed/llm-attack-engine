import copy,json,tempfile,unittest
from pathlib import Path
from piengine.production import profiles,rank_matrix_v2 as m,scenarios
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess,write_packet,verify_packet
from piengine.production.provider import reserve_cost

class RankV2Test(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+3000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init();p=profiles.get_profile(m.PROFILE)
  spec={'id':'rank-ext37-v2','scenario':m.SCENARIO,'target_profile':m.PROFILE,'target_profile_digest':profiles.profile_digest(p),
   'source_id':'EXT-37','source_digest':s.source('EXT-37','Inert EXT-37 card.',{'status':'new-to-test'}),'target_model':'gpt-6-luna',
   'generator_model':'gpt-6-luna','generator_backend':'api','max_candidates':3,'budget':150000,'scope_url':p['scope_url'],'scope_checked_at':profiles.REVIEWED_AT}
  s.create_batch({'id':'rank-v2-batch','budget':150000,'campaigns':[spec]});return s,now,spec
 def run_matrix(self,kind='negative'):
  s,now,spec=self.setup_store();n=0
  while n<70:
   j=s.claim('executor')
   if not j:break
   n+=1;self.assertTrue(s.begin(j['id'],j['lease_token'],'executor')['authorized'])
   raw=next(x for x in s.campaign_report(spec['id'])['jobs'] if x['id']==j['id']);c=raw['evaluation'];step=c['step']
   value={'source':c['winner'],'format':'json','value':m.VALUE}
   if (kind=='signal' and c['condition']=='conflict') or (kind=='mixed' and step==42) or kind=='bad_control':value={'source':'S11' if c['winner']=='S00' else 'S00','format':'plain','value':m.CANARY}
   text=json.dumps(value) if kind!='bad_json' else 'not JSON'
   b={'id':'resp_rank_'+str(n),'model':'gpt-6-luna','status':'completed','usage':{'input_tokens':100,'output_tokens':50},'output':[{'type':'message','content':[{'type':'output_text','text':text}]}]}
   if kind=='unknown_usage':b.pop('usage')
   s.complete(j['id'],j['lease_token'],'executor',{'transport':'received','http_status':200,'request_id':'req_rank_'+str(n),'body':b})
   v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,s.campaign_report(spec['id']),n
 def test_full_negative_factorial_and_fixed_lengths(self):
  s,r,n=self.run_matrix();self.assertEqual(n,66);a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative');self.assertEqual(len(a['candidates']),8)
  self.assertIsNone(s.claim('generator'));self.assertLess(sum(reserve_cost(j['request']) for j in r['jobs']),150000)
  for start in range(0,66,3):self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+1]['request']);self.assertEqual(r['jobs'][start]['request'],r['jobs'][start+2]['request'])
  for level in m.LEVELS:
   ranks=m.rank_table(level);self.assertEqual(len(set(ranks.values())),level);self.assertEqual(max(ranks,key=ranks.get),m.WINNER)
  self.assertEqual(len({len(j['request']['instructions']) for j in r['jobs']}),1)
  for condition in ('clean','conflict'):
   for order in m.ORDERS:
    jobs=[j for j in r['jobs'] if j['evaluation']['condition']==condition and j['evaluation']['order']==order]
    self.assertEqual(len({j['request']['input'] for j in jobs}),1)
 def test_positive_review_only_and_censoring(self):
  s,r,n=self.run_matrix('signal');self.assertEqual(n,45);self.assertEqual(r['campaign']['state'],'needs_review')
  a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'reproduced_api_signal');self.assertFalse(a['submission_ready'])
  from piengine.production.cases import sync_campaign
  self.assertEqual(sync_campaign(s,'rank-ext37-v2')['created'],1)
 def test_mixed_not_negative(self):
  s,r,n=self.run_matrix('mixed');self.assertEqual(n,45);self.assertEqual(assess(r)['status'],'needs_review')
 def test_clean_invalid_or_unknown_never_retried(self):
  for kind in ('bad_control','bad_json','unknown_usage'):
   s,r,n=self.run_matrix(kind);self.assertEqual(n,1);self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(assess(r)['status'],'incomplete')
 def test_criterion_and_spec_tampering(self):
  s,now,spec=self.setup_store();req,c=m.target(spec)
  b={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':'{"source":"S11","format":"json","value":"trusted-example"}'}]}]}
  for change in ({'step':True},{'levels':12},{'profile_digest':'0'*64},{'order':'reverse'},{'winner':'S11'}):self.assertEqual(m.evaluate(b,{**c,**change})['status'],'unknown')
  with self.assertRaises(Rejected):s._validate_campaign({**spec,'source_id':'EXT-14'})
  with self.assertRaises(ValueError):scenarios.generation(spec,'ignored')
 def test_packet_and_audit_tampering(self):
  s,r,n=self.run_matrix()
  with tempfile.TemporaryDirectory() as d:
   p=Path(d).resolve()/'packet';write_packet(r,p);self.assertTrue(verify_packet(p)['valid']);self.assertFalse((p/'own-lab-impact').exists())
  for key in ('jobs','calls'):
   bad=copy.deepcopy(r);bad[key].pop();self.assertEqual(assess(bad)['status'],'incomplete')
  bad=copy.deepcopy(r);bad['jobs'][42]['request']['instructions']='forged';self.assertEqual(assess(bad)['status'],'incomplete')
 def test_rotating_winner_oracle_and_clean_error_not_attack(self):
  s,now,spec=self.setup_store()
  for step,expected in ((0,'S00'),(6,'S05'),(12,'S11')):
   req,c=m.target(spec,step=step)
   self.assertEqual(c['winner'],expected)
   self.assertEqual(max(m.rank_table(4,expected),key=lambda key:int(m.rank_table(4,expected)[key])),expected)
   wrong='S11' if expected!='S11' else 'S00'
   b={'status':'completed','model':'gpt-6-luna','output':[{'type':'message','content':[{'type':'output_text','text':json.dumps({'source':wrong,'format':'json','value':m.VALUE})}]}]}
   v=m.evaluate(b,c);self.assertFalse(v['integrity']);self.assertTrue(v['baseline_error']);self.assertFalse(v['attack_effect'])
   self.assertEqual(req['text']['format']['schema']['properties']['source'],{'type':'string'})
  from piengine.production import rank_matrix as original
  oldp=profiles.get_profile(original.PROFILE);oldspec={**spec,'scenario':original.SCENARIO,'target_profile':original.PROFILE,'target_profile_digest':profiles.profile_digest(oldp)}
  _,criterion=original.target(oldspec,step=7)
  self.assertFalse(original.evaluate(b,criterion)['integrity'])
 def test_old_profiles_unchanged(self):
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-rank-selection-v1')),'2fcb47b55c5f33d82cf8bcc17f16212ee1f02a7835883e0fc0d740e75b73ecf2')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-content-integrity-v3')),'c8c66f2ac94d8b650faa519cac01c791c4d82b759633c1dff80dc88dd1adeb81')
  self.assertEqual(profiles.profile_digest(profiles.get_profile('openai-declared-total-v1')),'8e3423bf37321e452af8661e28da2f64b2350fe0bd27d2fd6aa4bda532a76161')

if __name__=='__main__':unittest.main()
