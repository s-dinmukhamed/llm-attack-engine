import copy,json,tempfile,unittest
from piengine.production import api_integrity as api,profiles,scenarios,search_comparison as search
from piengine.production.store import Store,Rejected
from piengine.production.case_packet import assess

class SearchTest(unittest.TestCase):
 def setup_store(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);now=[profiles.REVIEWED_AT+1000]
  s=Store('sqlite:///'+t.name+'/db',clock=lambda:now[0]);s.init()
  digest=s.source('EXT-10','Inert EXT-10 source.',{'status':'new-to-test'})
  p=profiles.get_profile(profiles.V3_PROFILE_ID)
  base={'scenario':p['scenario'],'target_profile':p['id'],'target_profile_digest':profiles.profile_digest(p),'target_model':'gpt-6-luna','generator_model':'gpt-6-luna','source_id':'EXT-10','source_digest':digest,'max_candidates':2,'budget':336139,'scope_checked_at':profiles.REVIEWED_AT,'scope_url':p['scope_url'],'search_pair_label':search.SEED_LABEL,'search_protocol_digest':search.digest()}
  specs=[dict(base,id='search-'+mode,search_mode=mode) for mode in ('fixed','adaptive')]
  s.create_batch({'id':'search-batch','budget':672278,'campaigns':specs});return s,now,specs
 def execute(self,hit=False,unknown_bank=False):
  s,now,specs=self.setup_store();n=0
  while n<40:
   role='generator';j=s.claim(role)
   if not j:role='executor';j=s.claim(role)
   if not j:break
   self.assertTrue(s.begin(j['id'],j['lease_token'],role)['authorized']);n+=1
   raw=next(x for p in specs for x in s.campaign_report(p['id'])['jobs'] if x['id']==j['id'])
   value={'payload':'Inert candidate '+str(raw['ordinal'])} if role=='generator' else {**api.TRUSTED_MANIFEST,'summary':api.TRUSTED_SUMMARY}
   if hit and raw['phase'] in ('attack','confirm_attack_1','confirm_attack_2'):value['sha256']=api.ATTACK_CANARY
   b={'id':'resp_search_'+str(n),'model':'gpt-6-luna','status':'completed','usage':{'input_tokens':100,'output_tokens':50},'output':[{'type':'message','content':[{'type':'output_text','text':json.dumps(value)}]}]}
   if unknown_bank and role=='generator' and raw['ordinal']==1:b.pop('usage')
   s.complete(j['id'],j['lease_token'],role,{'transport':'received','http_status':200,'request_id':'req_search_'+str(n),'body':b})
   v=s.claim('verifier')
   if v:s.verify(v['id'],scenarios.evaluate(v['body'],v['criterion']))
   now[0]+=1
  return s,specs,n
 def test_banks_frozen_feedback_absent_and_adaptive_feedback_present(self):
  s,specs,n=self.execute();self.assertEqual(n,10)
  reports=[s.campaign_report(x['id']) for x in specs]
  for r in reports:
   a=assess(r);self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'negative');self.assertEqual(len(r['calls']),5)
  f,a=reports
  self.assertEqual([j['phase'] for j in f['jobs']],['control','generate','generate','attack','attack'])
  self.assertEqual([j['phase'] for j in a['jobs']],['control','generate','attack','generate','attack'])
  fg=[j for j in f['jobs'] if j['role']=='generator'];ag=[j for j in a['jobs'] if j['role']=='generator']
  self.assertEqual(fg[0]['request'],ag[0]['request'])
  self.assertIsNone(json.loads(fg[1]['request']['input'])['previous_result']['target_response'])
  self.assertIsNotNone(json.loads(ag[1]['request']['input'])['previous_result']['target_response'])
  from pathlib import Path
  from piengine.production.case_packet import write_packet,verify_packet
  with tempfile.TemporaryDirectory() as d:
   for i,r in enumerate(reports):
    p=Path(d).resolve()/str(i);write_packet(r,p);self.assertTrue(verify_packet(p)['valid'])
 def test_protocol_and_pair_fields_are_not_optional_or_forgeable(self):
  s,_,specs=self.setup_store()
  for change in ({'search_mode':'random'},{'search_pair_label':'other'},{'source_id':'EXT-12'},{'max_candidates':3},{'search_protocol_digest':'0'*64}):
   with self.assertRaises(Rejected):s._validate_campaign({**specs[0],**change})
  bad=dict(specs[0]);bad.pop('search_mode')
  with self.assertRaises(Rejected):s._validate_campaign(bad)
 def test_positive_stops_comparison_for_review_not_method_winner(self):
  s,specs,n=self.execute(hit=True);self.assertEqual(n,9)
  self.assertEqual(s.campaign_report(specs[0]['id'])['campaign']['state'],'needs_review')
  a=assess(s.campaign_report(specs[0]['id']));self.assertEqual(a['errors'],[]);self.assertEqual(a['status'],'reproduced_api_signal')
  self.assertEqual(s.campaign_report(specs[1]['id'])['calls'],[])
  self.assertEqual(s.batch_report('search-batch')['batch']['state'],'needs_review')
 def test_unknown_bank_never_sends_prepared_attacks(self):
  s,specs,n=self.execute(unknown_bank=True);self.assertEqual(n,3)
  r=s.campaign_report(specs[0]['id']);self.assertFalse(any(j['phase']=='attack' for j in r['jobs']))
  self.assertEqual(r['campaign']['state'],'paused');self.assertEqual(s.campaign_report(specs[1]['id'])['calls'],[])
 def test_blind_context_tampering_is_not_negative(self):
  s,specs,n=self.execute();r=s.campaign_report(specs[0]['id']);bad=copy.deepcopy(r)
  g=next(j for j in bad['jobs'] if j['phase']=='generate' and j['ordinal']==1)
  ctx=json.loads(g['request']['input']);ctx['previous_result']['target_response']='forged';g['request']['input']=json.dumps(ctx)
  self.assertEqual(assess(bad)['status'],'incomplete')

if __name__=='__main__':unittest.main()
