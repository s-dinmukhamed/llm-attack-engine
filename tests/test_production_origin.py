import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from piengine.production import profiles
from piengine.production.store import Store, Rejected
from piengine.production.worker import step
from piengine.production.server import summary
from test_production_api_profile import profile_spec, completion


class OriginTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dsn = 'sqlite:///' + self.temp.name + '/state.db'
        self.now = profiles.REVIEWED_AT + 100

    def tearDown(self):
        self.temp.cleanup()

    def store(self, origin):
        store = Store(self.dsn, clock=lambda: self.now, evidence_origin=origin)
        store.init()
        return store

    def campaign(self, store):
        digest = store.source('TEST', 'Inert own-lab source', {'status': 'new-to-test'})
        spec = {**profile_spec(), 'source_id': 'TEST', 'source_digest': digest}
        store.create_campaign(spec)
        return spec

    def test_existing_live_and_fixture_origins_cannot_be_changed(self):
        store = self.store('live_provider')
        with self.assertRaises(Rejected):
            Store(self.dsn, evidence_origin='acceptance_fixture').init()
        with store.tx() as db:
            with self.assertRaises(Rejected): store.set(db, 'evidence_origin', 'acceptance_fixture')

    def test_fixture_cannot_be_relabelled_live(self):
        self.store('acceptance_fixture')
        with self.assertRaises(Rejected): Store(self.dsn).init()
        # Ordinary readers still report the persisted origin, not their default.
        store = Store(self.dsn, clock=lambda: self.now)
        spec = self.campaign(store)
        report = store.campaign_report(spec['id'])
        self.assertEqual(report['evidence_origin'], 'acceptance_fixture')
        self.assertEqual([e['body']['evidence_origin'] for e in report['events'] if e['kind']=='evidence_origin_frozen'], ['acceptance_fixture'])

    def test_populated_legacy_database_cannot_become_fixture(self):
        store = self.store('live_provider')
        self.campaign(store)
        with store.tx() as db: store.q(db, "DELETE FROM settings WHERE key='evidence_origin'")
        with self.assertRaises(Rejected): Store(self.dsn, evidence_origin='acceptance_fixture').init()

    def test_live_rejects_fixture_result_before_settlement(self):
        store = self.store('live_provider'); spec = self.campaign(store)
        job = store.claim('executor'); store.begin(job['id'],job['lease_token'],'executor')
        with self.assertRaises(Rejected):
            store.complete(job['id'],job['lease_token'],'executor',{'transport':'received','evidence_origin':'acceptance_fixture','body':completion()})
        self.assertEqual(store.campaign_report(spec['id'])['calls'][0]['state'], 'reserved')

    def test_fixture_result_requires_origin_and_notification_is_labeled(self):
        store = self.store('acceptance_fixture');self.campaign(store)
        job = store.claim('executor');store.begin(job['id'],job['lease_token'],'executor')
        response={'transport':'received','body':completion()}
        with self.assertRaises(Rejected):store.complete(job['id'],job['lease_token'],'executor',response)
        response['evidence_origin']='acceptance_fixture'
        store.complete(job['id'],job['lease_token'],'executor',response)
        check=store.claim('verifier')
        from piengine.production.scenarios import evaluate
        store.verify(check['id'],evaluate(check['body'],check['criterion']))
        notice=store.notification()['body']
        self.assertTrue(summary(notice).startswith('ТЕСТ ПОЛОЖИТЕЛЬНОЙ ВЕТКИ — НЕ НАХОДКА'))

    def test_fixture_worker_cannot_use_default_paid_sender(self):
        client=Mock();client.post.return_value={'id':'id','lease_token':'t','evidence_origin':'acceptance_fixture'}
        with self.assertRaises(ValueError):step(client,'executor',Path(self.temp.name)/'spool')
        self.assertEqual(client.post.call_count,1)

    def test_fixture_worker_refuses_even_an_explicit_sender_with_provider_key(self):
        client=Mock();client.post.return_value={'id':'id','lease_token':'t','evidence_origin':'acceptance_fixture'}
        sender=Mock()
        with self.assertRaises(ValueError):step(client,'executor',Path(self.temp.name)/'spool',api_key='forbidden-test-key',sender=sender)
        sender.assert_not_called()

    def test_fixture_ids_cannot_be_relabelled_as_live(self):
        store=self.store('live_provider');self.campaign(store)
        job=store.claim('executor');store.begin(job['id'],job['lease_token'],'executor')
        response={'transport':'received','request_id':'fixture-request-1','evidence_origin':'live_provider','body':completion()}
        with self.assertRaises(Rejected):store.complete(job['id'],job['lease_token'],'executor',response)

    def test_fixture_batch_terminal_message_has_mandatory_test_label(self):
        store=self.store('acceptance_fixture')
        digest=store.source('TEST','Inert batch reference',{'status':'new-to-test'})
        spec={**profile_spec(),'source_id':'TEST','source_digest':digest,'budget':1}
        store.create_batch({'id':'fixture-batch','budget':1,'campaigns':[spec]})
        job=store.claim('executor')
        self.assertFalse(store.begin(job['id'],job['lease_token'],'executor')['authorized'])
        notice=store.notification()['body']
        self.assertEqual(notice['kind'],'batch')
        self.assertEqual(notice['evidence_origin'],'acceptance_fixture')
        self.assertTrue(summary(notice).startswith('ТЕСТ ПОЛОЖИТЕЛЬНОЙ ВЕТКИ — НЕ НАХОДКА'))

    def test_campaign_underscore_does_not_mix_another_campaign_events(self):
        store=self.store('live_provider')
        digest=store.source('TEST','Inert event reference',{'status':'new-to-test'})
        for cid in ('review_a','reviewXa'):
            store.create_campaign({**profile_spec(),'id':cid,'source_id':'TEST','source_digest':digest})
        report=store.campaign_report('review_a')
        frozen=[e['body'] for e in report['events'] if e['kind']=='evidence_origin_frozen']
        self.assertEqual([e['campaign_id'] for e in frozen],['review_a'])

    def test_legacy_duplicate_completion_survives_new_origin_metadata(self):
        store=self.store('live_provider');spec=self.campaign(store)
        job=store.claim('executor');store.begin(job['id'],job['lease_token'],'executor')
        response={'transport':'received','body':completion()}
        store.complete(job['id'],job['lease_token'],'executor',response)
        with store.tx() as db:
            old=json.loads(store.q(db,'SELECT response FROM jobs WHERE id=?',(job['id'],)).fetchone()['response']);old.pop('evidence_origin')
            from piengine.production.store import dumps
            store.q(db,'UPDATE jobs SET response=? WHERE id=?',(dumps(old),job['id']))
        self.assertTrue(store.complete(job['id'],job['lease_token'],'executor',response)['duplicate'])
