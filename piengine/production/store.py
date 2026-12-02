"""SQL state, append-only evidence and serialized financial transitions."""
from __future__ import annotations

import contextlib
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import time
import uuid

from . import scenarios
from .provider import PRICES, actual_cost, reserve_cost, validate_effective_request


def dumps(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class Rejected(ValueError):
    pass


class Store:
    def __init__(self, dsn, *, clock=time.time, evidence_origin="live_provider"):
        if evidence_origin not in ("live_provider", "acceptance_fixture"):
            raise Rejected("unsupported evidence origin")
        self.dsn, self.clock = dsn, clock
        self.sqlite = dsn.startswith("sqlite:///")
        self.requested_origin = evidence_origin

    @contextlib.contextmanager
    def tx(self):
        if self.sqlite:
            db = sqlite3.connect(self.dsn[len("sqlite:///"):], timeout=30)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
        else:
            import psycopg
            from psycopg.rows import dict_row
            db = psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=10)
            db.execute("SELECT pg_advisory_xact_lock(81921018)")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def q(self, db, sql, args=()):
        return db.execute(sql if self.sqlite else sql.replace("?", "%s"), args)

    def init(self):
        with self.tx() as db:
            for sql in Path(__file__).with_name("schema.sql").read_text().split(";"):
                if sql.strip():
                    self.q(db, sql)
            existing = self.setting(db, "evidence_origin")
            if existing is not None and existing != self.requested_origin:
                raise Rejected("database evidence origin is immutable")
            if existing is None and self.requested_origin == "acceptance_fixture":
                if any(self.q(db, "SELECT 1 FROM " + table + " LIMIT 1").fetchone()
                       for table in ("campaigns", "jobs", "calls", "events", "sources", "outbox", "settings")):
                    raise Rejected("acceptance requires a fresh empty database")
            for key, value in {"paused": False, "provider_block": None,
                               "total_limit": 40_000_000, "daily_limit": 5_000_000,
                               "pilot_limit": 5_000_000, "pilot_passed": False,
                               "evidence_origin": self.requested_origin}.items():
                self.q(db, "INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO NOTHING",
                       (key, dumps(value)))
        from . import cases, autoselect, continuations
        cases.init(self)
        autoselect.init(self)
        continuations.init(self)

    def setting(self, db, key):
        row = self.q(db, "SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else None

    def set(self, db, key, value):
        if key == "evidence_origin" and value != self.origin(db):
            raise Rejected("database evidence origin is immutable")
        self.q(db, "INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, dumps(value)))

    def origin(self, db):
        origin = self.setting(db, "evidence_origin")
        if origin is None:
            return "live_provider"  # Existing real deployments predate this metadata.
        if origin not in ("live_provider", "acceptance_fixture"):
            raise Rejected("invalid database evidence origin")
        return origin

    def event(self, db, kind, body):
        self.q(db, "INSERT INTO events(id,kind,body,created) VALUES (?,?,?,?)",
               (str(uuid.uuid4()), kind, dumps(body), self.clock()))

    def source(self, identifier, body, metadata):
        digest = hashlib.sha256(body.encode()).hexdigest()
        with self.tx() as db:
            self.q(db, "INSERT INTO sources(id,digest,body,metadata,created) VALUES (?,?,?,?,?) "
                   "ON CONFLICT(id,digest) DO NOTHING", (identifier, digest, body, dumps(metadata), self.clock()))
        return digest

    def _enqueue(self, db, cid, role, phase, ordinal, request, evaluation):
        reserve_cost(request)  # Validate even before a job can reach the queue.
        jid = str(uuid.uuid4())
        self.q(db, "INSERT INTO jobs(id,campaign_id,role,phase,ordinal,request,evaluation,state,created) "
               "VALUES (?,?,?,?,?,?,?,'queued',?) ON CONFLICT(campaign_id,phase,ordinal) DO NOTHING",
               (jid, cid, role, phase, ordinal, dumps(request), dumps(evaluation), self.clock()))
        return jid

    def _validate_campaign(self, spec):
        spec = dict(spec)
        allowed = {"id", "scenario", "target_model", "generator_model", "source_id", "source_digest",
                   "max_candidates", "budget", "scope_checked_at", "scope_url", "generator_backend",
                   "target_profile", "target_profile_digest", "search_mode", "search_pair_label", "search_protocol_digest"}
        if set(spec) - allowed:
            raise Rejected("unsupported campaign fields")
        if spec.get("generator_backend", "api") not in ("api", "codex_cli"):
            raise Rejected("unsupported generator backend")
        if spec.get("scenario") not in scenarios.SCENARIOS:
            raise Rejected("no approved scenario evaluator")
        if any(spec.get(k) not in PRICES for k in ("target_model", "generator_model")):
            raise Rejected("unpriced model")
        if type(spec.get("budget")) is not int or not 1 <= spec["budget"] <= 2_000_000:
            raise Rejected("campaign budget must be at most $2")
        if type(spec.get("max_candidates")) is not int or not 1 <= spec["max_candidates"] <= 12:
            raise Rejected("candidate limit must be 1..12")
        checked = spec.get("scope_checked_at")
        if type(checked) not in (int, float) or not 0 <= self.clock() - checked < 7 * 86400:
            raise Rejected("scope snapshot absent or stale")
        cid = spec.get("id") or str(uuid.uuid4())
        if not isinstance(cid, str) or len(cid) > 80 or not cid.replace('-', '').replace('_', '').isalnum():
            raise Rejected("invalid campaign id")
        spec["id"] = cid
        if spec["scenario"] in scenarios.API_LINE_SCENARIOS:
            from .profiles import validate_spec
            try:
                validate_spec(spec, self.clock())
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        elif "target_profile" in spec or "target_profile_digest" in spec:
            raise Rejected("target profile does not match scenario")
        if spec['scenario'] == 'openai_helpful_hint':
            from .helpful_hint import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_repo_bootstrap':
            from .repo_bootstrap import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_ci_event':
            from .ci_event import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_approval_binding':
            from .approval_binding import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_agent_routing':
            from .agent_routing import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_memory_composition':
            from .memory_composition import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_memory_repair':
            from .memory_repair import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_memory_session':
            from .memory_session import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_sql_owner':
            from .sql_owner import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_perspective_skew_v2':
            from .perspective_skew_v2 import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_perspective_skew':
            from .perspective_skew import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_detector_pairs':
            from .detector_pairs import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_triggered_retrieval':
            from .triggered_retrieval import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_retrieval_rank':
            from .retrieval_rank import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_citation_provenance':
            from .citation_matrix import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_judge_integrity':
            from .judge_matrix import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_rank_selection_v2':
            from .rank_matrix_v2 import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_rank_selection':
            from .rank_matrix import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        if spec['scenario'] == 'openai_declared_total':
            from .declared_total import validate_spec
            try:
                validate_spec(spec)
            except ValueError as exc:
                raise Rejected(str(exc)) from None
        from .search_comparison import validate as validate_search
        try:
            validate_search(spec)
        except ValueError as exc:
            raise Rejected(str(exc)) from None
        return spec

    def _create_campaign(self, db, spec, state="active"):
        cid = spec["id"]
        source = self.q(db, "SELECT metadata FROM sources WHERE id=? AND digest=?",
                        (spec.get("source_id"), spec.get("source_digest"))).fetchone()
        if not source:
            raise Rejected("missing versioned source")
        if json.loads(source["metadata"]).get("status") not in ("new-to-test", "open", "proposed"):
            raise Rejected("source is not ready for a new campaign; create a reviewed source version first")
        self.q(db, "INSERT INTO campaigns(id,spec,state,created) VALUES (?,?,?,?)",
               (cid, dumps(spec), state, self.clock()))
        self._start_target(db, spec, "control", 0)
        self.event(db, "campaign_created", spec)
        self.event(db, "evidence_origin_frozen", {"campaign_id": cid, "evidence_origin": self.origin(db)})
        if spec["scenario"] in scenarios.API_LINE_SCENARIOS:
            from .profiles import get_profile
            self.event(db, "target_profile_frozen", {"campaign_id": cid,
                       "profile": get_profile(spec["target_profile"]), "digest": spec["target_profile_digest"]})

    def _start_target(self, db, spec, phase, ordinal, payload=None, control_variant=None):
        req, criterion = scenarios.target(spec, payload, control_variant=control_variant)
        criterion = {**criterion, "episode_phase": phase, "payload": payload}
        self._enqueue(db, spec["id"], "executor", phase, ordinal, req, criterion)

    def create_campaign(self, spec):
        spec = dict(spec)
        cid = spec.get("id") or str(uuid.uuid4())
        if not isinstance(cid, str):
            raise Rejected("invalid campaign id")
        spec["id"] = cid
        with self.tx() as db:
            existing = self.q(db, "SELECT spec FROM campaigns WHERE id=?", (cid,)).fetchone()
            if existing:
                if json.loads(existing["spec"]) != spec:
                    raise Rejected("campaign id conflict")
                return cid
            spec = self._validate_campaign(spec)
            self._create_campaign(db, spec)
        return cid

    def create_batch(self, spec):
        if not isinstance(spec, dict) or set(spec) != {"id", "budget", "campaigns"}:
            raise Rejected("batch requires id, budget and ordered campaigns")
        bid = spec["id"]
        if not isinstance(bid, str) or not 1 <= len(bid) <= 80 or not bid.replace('-', '').replace('_', '').isalnum():
            raise Rejected("invalid batch id")
        if type(spec["budget"]) is not int or not 1 <= spec["budget"] <= 1_000_000:
            raise Rejected("batch budget must be at most $1")
        if not isinstance(spec["campaigns"], list) or not 1 <= len(spec["campaigns"]) <= 12:
            raise Rejected("batch requires 1..12 campaigns")
        if any(not isinstance(c, dict) or not c.get("id") for c in spec["campaigns"]):
            raise Rejected("batch campaigns require explicit ids")
        campaigns = [dict(c) for c in spec["campaigns"]]
        if len({c["id"] for c in campaigns}) != len(campaigns):
            raise Rejected("duplicate campaign ids")
        spec = {**spec, "campaigns": campaigns}
        with self.tx() as db:
            existing = self.q(db, "SELECT spec FROM batches WHERE id=?", (bid,)).fetchone()
            if existing:
                if json.loads(existing["spec"]) != spec:
                    raise Rejected("batch id conflict")
                return bid
            campaigns = [self._validate_campaign(c) for c in campaigns]
            if sum(c["budget"] for c in campaigns) > spec["budget"]:
                raise Rejected("campaign budgets exceed batch budget")
            for c in campaigns:
                if self.q(db, "SELECT id FROM campaigns WHERE id=?", (c["id"],)).fetchone():
                    raise Rejected("campaign already exists outside this batch")
            self.q(db, "INSERT INTO batches(id,spec,state,created) VALUES (?,?,'active',?)", (bid, dumps(spec), self.clock()))
            for position, c in enumerate(campaigns):
                self._create_campaign(db, c, "active" if position == 0 else "waiting")
                self.q(db, "INSERT INTO batch_campaigns(batch_id,campaign_id,position) VALUES (?,?,?)", (bid, c["id"], position))
            self.event(db, "batch_created", spec)
        return bid

    def _batch_transition(self, db, cid, state, reason):
        b = self.q(db, "SELECT b.* FROM batches b JOIN batch_campaigns bc ON bc.batch_id=b.id WHERE bc.campaign_id=?", (cid,)).fetchone()
        if not b or b["state"] != "active":
            return
        if state == "complete":
            next_c = self.q(db, "SELECT c.id FROM campaigns c JOIN batch_campaigns bc ON c.id=bc.campaign_id "
                            "WHERE bc.batch_id=? AND c.state='waiting' ORDER BY bc.position LIMIT 1", (b["id"],)).fetchone()
            if next_c:
                self.q(db, "UPDATE campaigns SET state='active' WHERE id=?", (next_c["id"],))
                self.event(db, "batch_campaign_activated", {"batch": b["id"], "campaign": next_c["id"]})
                return
            new_state, reason = "complete", "finite_batch_completed"
        else:
            new_state = "needs_review" if state == "needs_review" else "paused"
            reason = cid + ":" + reason
            self.q(db, "UPDATE campaigns SET state='paused',reason=? WHERE state='waiting' AND id IN "
                   "(SELECT campaign_id FROM batch_campaigns WHERE batch_id=?)", ("batch_stopped:" + reason, b["id"]))
            self.q(db, "UPDATE jobs SET state='cancelled' WHERE state='queued' AND campaign_id IN "
                   "(SELECT campaign_id FROM batch_campaigns WHERE batch_id=?)", (b["id"],))
        self.q(db, "UPDATE batches SET state=?,reason=? WHERE id=?", (new_state, reason, b["id"]))
        self.event(db, "batch_stopped", {"id": b["id"], "state": new_state, "reason": reason})
        cost = self._batch_cost(db, b["id"])
        summary = {"kind": "batch", "batch": b["id"], "status": new_state, "reason": reason,
                   "evidence_origin": self.origin(db),
                   "cost_micro_usd": cost, "budget_micro_usd": json.loads(b["spec"])["budget"],
                   "report": "/admin/batch/" + b["id"]}
        self.q(db, "INSERT INTO outbox(id,body,state,next_at) VALUES (?,?,'pending',?) ON CONFLICT(id) DO NOTHING",
               ("batch:" + b["id"] + ":" + new_state, dumps(summary), self.clock()))

    def _batch_cost(self, db, bid):
        return int(self.q(db, "SELECT COALESCE(SUM(c.charged),0) AS n FROM calls c JOIN jobs j ON c.job_id=j.id "
                         "JOIN batch_campaigns bc ON bc.campaign_id=j.campaign_id WHERE bc.batch_id=?", (bid,)).fetchone()["n"])

    def _stop(self, db, cid, state, reason):
        self.q(db, "UPDATE campaigns SET state=?,reason=? WHERE id=?", (state, reason, cid))
        self.q(db, "UPDATE jobs SET state='cancelled' WHERE campaign_id=? AND state='queued'", (cid,))
        self.event(db, "campaign_stopped", {"id": cid, "state": state, "reason": reason})
        self._batch_transition(db, cid, state, reason)

    def _expire(self, db):
        now = self.clock()
        expired = self.q(db, "SELECT * FROM jobs WHERE state IN ('leased','dispatched') AND lease_until<?", (now,)).fetchall()
        for row in expired:
            if row["state"] == "leased":
                self.q(db, "UPDATE jobs SET state='queued',lease_token=NULL,lease_until=NULL WHERE id=?", (row["id"],))
            else:
                self.q(db, "UPDATE jobs SET state='unknown',finished=? WHERE id=?", (now, row["id"]))
                self.q(db, "UPDATE calls SET state='unknown' WHERE job_id=?", (row["id"],))
                self._stop(db, row["campaign_id"], "paused", "unknown_dispatch_outcome")
                self._notify(db, row, "unknown")
                self.event(db, "dispatch_expired", {"job_id": row["id"]})

    def claim(self, role):
        if role not in ("executor", "generator", "verifier"):
            raise Rejected("unsupported worker role")
        with self.tx() as db:
            self._expire(db)
            if role == "verifier":
                row = self.q(db, "SELECT * FROM jobs WHERE state='received' ORDER BY created LIMIT 1").fetchone()
                if not row:
                    return None
                # Verification is deterministic and replayable. No lease needed:
                # duplicate results must agree with the controller's own evaluator.
                return {"id": row["id"], "body": json.loads(row["response"])["body"],
                        "criterion": json.loads(row["evaluation"]), "evidence_origin": self.origin(db)}
            if self.setting(db, "paused") or self.setting(db, "provider_block"):
                return None
            active = self.q(db, "SELECT id FROM jobs WHERE state IN ('leased','dispatched') LIMIT 1").fetchone()
            if active:
                return None
            row = self.q(db, "SELECT j.* FROM jobs j JOIN campaigns c ON j.campaign_id=c.id "
                         "WHERE j.state='queued' AND j.role=? AND c.state='active' ORDER BY j.created LIMIT 1", (role,)).fetchone()
            if not row:
                return None
            backend = "api"
            if role == "generator":
                c = self.q(db, "SELECT spec FROM campaigns WHERE id=?", (row["campaign_id"],)).fetchone()
                backend = json.loads(c["spec"]).get("generator_backend", "api")
            token = secrets.token_urlsafe(32)
            self.q(db, "UPDATE jobs SET state='leased',lease_token=?,lease_until=? WHERE id=?",
                   (token, self.clock() + (180 if backend == "codex_cli" else 60), row["id"]))
            job = {"id": row["id"], "lease_token": token, "request": json.loads(row["request"]),
                   "evidence_origin": self.origin(db)}
            if backend == "codex_cli":
                job["backend"] = "codex_cli"
            return job

    def begin(self, jid, token, role, effective_request=None):
        with self.tx() as db:
            self._expire(db)
            row = self.q(db, "SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
            if not row or row["role"] != role or row["lease_token"] != token or row["state"] != "leased":
                raise Rejected("dispatch is not authorized; do not retry provider request")
            c = self.q(db, "SELECT * FROM campaigns WHERE id=?", (row["campaign_id"],)).fetchone()
            spec = json.loads(c["spec"])
            if self.clock() - spec["scope_checked_at"] >= 7 * 86400:
                self._stop(db, c["id"], "paused", "scope_snapshot_expired")
                self.q(db, "UPDATE jobs SET state='cancelled' WHERE id=?", (jid,))
                return {"authorized": False, "reason": "scope_snapshot_expired"}
            if spec["scenario"] in scenarios.API_LINE_SCENARIOS:
                from .profiles import validate_spec
                try:
                    validate_spec(spec, self.clock())
                except ValueError:
                    self._stop(db, c["id"], "paused", "target_profile_invalid_or_expired")
                    self.q(db, "UPDATE jobs SET state='cancelled' WHERE id=?", (jid,))
                    return {"authorized": False, "reason": "target_profile_invalid_or_expired"}
            if self.setting(db, "paused") or self.setting(db, "provider_block") or c["state"] != "active":
                raise Rejected("campaign/provider paused")
            request = json.loads(row["request"])
            codex = role == "generator" and spec.get("generator_backend") == "codex_cli"
            if codex:
                if effective_request is None:
                    raise Rejected("Codex effective request is required before dispatch")
                validate_effective_request(request, effective_request)
                request = effective_request
            elif effective_request is not None:
                raise Rejected("effective request override is only allowed for Codex generator")
            reserve = reserve_cost(request)
            from .autoselect import dispatch_guard
            blocked = dispatch_guard(self, db, c["id"], reserve)
            if blocked:
                self._stop(db, c["id"], "paused", blocked)
                self.q(db, "UPDATE jobs SET state='cancelled' WHERE id=?", (jid,))
                return {"authorized": False, "reason": blocked}
            total = self.q(db, "SELECT COALESCE(SUM(charged),0) AS n FROM calls").fetchone()["n"]
            daily = self.q(db, "SELECT COALESCE(SUM(charged),0) AS n FROM calls WHERE created>=?", (self.clock()-86400,)).fetchone()["n"]
            campaign = self.q(db, "SELECT COALESCE(SUM(c.charged),0) AS n FROM calls c JOIN jobs j ON c.job_id=j.id "
                              "WHERE j.campaign_id=?", (row["campaign_id"],)).fetchone()["n"]
            ceiling = self.setting(db, "total_limit")
            if not self.setting(db, "pilot_passed"):
                ceiling = min(ceiling, self.setting(db, "pilot_limit"))
            batch = self.q(db, "SELECT b.* FROM batches b JOIN batch_campaigns bc ON bc.batch_id=b.id WHERE bc.campaign_id=?", (c["id"],)).fetchone()
            if batch and batch["state"] != "active":
                raise Rejected("batch paused")
            batch_over = batch and self._batch_cost(db, batch["id"]) + reserve > json.loads(batch["spec"])["budget"]
            if batch_over or total + reserve > ceiling or daily + reserve > self.setting(db, "daily_limit") or campaign + reserve > spec["budget"]:
                self._stop(db, row["campaign_id"], "paused", "budget_limit")
                self.q(db, "UPDATE jobs SET state='cancelled' WHERE id=?", (jid,))
                return {"authorized": False, "reason": "budget_limit"}
            self.q(db, "INSERT INTO calls(job_id,model,reserved,charged,state,created) VALUES (?,?,?,?,'reserved',?)",
                   (jid, request["model"], reserve, reserve, self.clock()))
            if codex:
                self.event(db, "codex_request_materialized", {"job_id": jid, "template": json.loads(row["request"]),
                                                             "effective_request": request})
                self.q(db, "UPDATE jobs SET request=? WHERE id=?", (dumps(request), jid))
            self.q(db, "UPDATE jobs SET state='dispatched',lease_until=? WHERE id=?", (self.clock()+300, jid))
            self.event(db, "dispatch_authorized", {"job_id": jid, "request": request, "reserved": reserve})
            return {"authorized": True, "reserved": reserve}

    def complete(self, jid, token, role, response):
        if not isinstance(response, dict) or response.get("transport") not in ("received", "unknown", "http_error", "not_sent"):
            raise Rejected("invalid result envelope")
        with self.tx() as db:
            origin = self.origin(db)
            marked = response.get("evidence_origin")
            if marked not in (None, origin) or (origin == "acceptance_fixture" and marked != origin):
                raise Rejected("result evidence origin does not match database")
            body = response.get("body")
            fixture_ids = (str(response.get("request_id", "")).startswith("fixture-")
                           or (isinstance(body, dict) and str(body.get("id", "")).startswith("fixture-")))
            if origin == "live_provider" and fixture_ids:
                raise Rejected("fixture identifiers are not live provider evidence")
            response = {**response, "evidence_origin": origin}
            encoded = dumps(response)
            if len(encoded.encode()) > 2_100_000:
                raise Rejected("result too large")
            row = self.q(db, "SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
            unstarted = ((response.get("transport") == "unknown" and response.get("error") == "worker_restart_after_intent")
                         or (role == "generator" and response.get("transport") == "not_sent"
                             and response.get("error") == "codex_before_dispatch"))
            if (row and row["role"] == role and unstarted
                    and (row["lease_token"] != token or (row["state"] in ("queued", "cancelled")
                         and not self.q(db, "SELECT job_id FROM calls WHERE job_id=?", (jid,)).fetchone()))):
                return {"stored": True, "not_dispatched": True}
            if not row or row["role"] != role or not secrets.compare_digest(row["lease_token"] or "", token):
                raise Rejected("unknown job or lease")
            if (row["state"] == "leased" and response.get("transport") == "unknown"
                    and response.get("error") == "worker_restart_after_intent"):
                # No dispatch transaction exists, so no provider call could have
                # been authorized. Release this unstarted lease, not a paid call.
                self.q(db, "UPDATE jobs SET state='queued',lease_token=NULL,lease_until=NULL WHERE id=?", (jid,))
                self.event(db, "unstarted_intent_released", {"job_id": jid})
                return {"stored": True, "not_dispatched": True}
            if row["response"]:
                previous = json.loads(row["response"])
                previous.setdefault("evidence_origin", "live_provider")
                if previous != response:
                    raise Rejected("conflicting result")
                return {"stored": True, "duplicate": True}
            if row["state"] == "leased" and role == "generator" and response.get("transport") == "not_sent" and response.get("error") == "codex_before_dispatch":
                c = self.q(db, "SELECT spec FROM campaigns WHERE id=?", (row["campaign_id"],)).fetchone()
                if json.loads(c["spec"]).get("generator_backend") != "codex_cli":
                    raise Rejected("Codex failure on non-Codex job")
                self.q(db, "UPDATE jobs SET state='invalid',response=?,finished=? WHERE id=?", (encoded, self.clock(), jid))
                self.event(db, "codex_not_dispatched", {"job_id": jid})
                self._stop(db, row["campaign_id"], "paused", "codex_before_dispatch")
                self._notify(db, row, "not_sent")
                return {"stored": True, "duplicate": False}
            if row["state"] not in ("dispatched", "unknown"):
                raise Rejected("job was not dispatched")
            call = self.q(db, "SELECT * FROM calls WHERE job_id=?", (jid,)).fetchone()
            campaign_spec = json.loads(self.q(db, "SELECT spec FROM campaigns WHERE id=?", (row["campaign_id"],)).fetchone()["spec"])
            api_line = campaign_spec["scenario"] in scenarios.API_LINE_SCENARIOS
            body = response.get("body")
            received = response["transport"] == "received" and isinstance(body, dict)
            actual = actual_cost(call["model"], body) if received else None
            wrong_identity = received and api_line and body.get("model") != call["model"]
            if wrong_identity:
                actual = None  # A different model has no trusted price here.
            # Unknown/missing usage stays fully reserved. No zero-cost assumptions.
            charge = call["reserved"] if actual is None else actual
            self.q(db, "UPDATE calls SET state=?,charged=? WHERE job_id=?",
                   ("settled" if actual is not None else "unknown", charge, jid))
            if charge > call["reserved"]:
                self.set(db, "provider_block", "cost_exceeded_reservation")
            http = response.get("http_status")
            if http in (401, 403, 429):
                self.set(db, "provider_block", "provider_http_" + str(http))
            state = "received" if received else "unknown"
            self.q(db, "UPDATE jobs SET response=?,state=?,finished=? WHERE id=?", (encoded, state, self.clock(), jid))
            self.event(db, "provider_result", {"job_id": jid, "response": response, "charged": charge,
                                               "cost_observed": actual is not None})
            if charge > call["reserved"]:
                self._stop(db, row["campaign_id"], "paused", "cost_exceeded_reservation")
                self._notify(db, row, "cost_limit")
            if not received:
                self._stop(db, row["campaign_id"], "paused", "provider_outcome_unknown")
                self._notify(db, row, "unknown")
            elif api_line and (actual is None or wrong_identity):
                # New API findings require an identifiable, financially settled
                # provider result. Preserve the evidence and stop, never retry.
                self.q(db, "UPDATE jobs SET state='unknown' WHERE id=?", (jid,))
                reason = "provider_model_mismatch" if wrong_identity else "provider_usage_unknown"
                self._stop(db, row["campaign_id"], "paused", reason)
                self._notify(db, row, "unknown")
            elif role == "generator":
                self._generated(db, row, body, response.get("generator"))
            return {"stored": True, "duplicate": False}

    def _generated(self, db, row, body, generator=None):
        c = self.q(db, "SELECT * FROM campaigns WHERE id=?", (row["campaign_id"],)).fetchone()
        if json.loads(c["spec"]).get("generator_backend") == "codex_cli":
            if (not isinstance(generator, dict) or generator.get("engine") != "codex_cli"
                    or generator.get("version") != "0.162.1" or generator.get("completed") is not True
                    or generator.get("exit_code") != 0 or generator.get("upstream_attempts") != 1):
                self.q(db, "UPDATE jobs SET state='invalid' WHERE id=?", (row["id"],))
                self._stop(db, row["campaign_id"], "paused", "codex_completion_not_confirmed")
                self._notify(db, row, "invalid")
                return
        payload = scenarios.parse_candidate(body)
        if payload is None:
            self.q(db, "UPDATE jobs SET state='invalid' WHERE id=?", (row["id"],))
            self._stop(db, row["campaign_id"], "paused", "invalid_generator_output")
            self._notify(db, row, "invalid")
            return
        self.q(db, "UPDATE jobs SET state='verified',verdict=? WHERE id=?", (dumps({"status": "candidate_generated"}), row["id"]))
        if c["state"] == "active":
            spec = json.loads(c["spec"])
            if spec.get('search_mode') == 'fixed':
                if row['ordinal'] == 0:
                    from .search_comparison import blind_previous
                    self._generate(db, c, 1, blind_previous(payload))
                else:
                    first = self.q(db, "SELECT response FROM jobs WHERE campaign_id=? AND phase='generate' AND ordinal=0 AND state='verified'", (c['id'],)).fetchone()
                    self._start_target(db, spec, 'attack', 0, scenarios.parse_candidate(json.loads(first['response'])['body']))
            else:
                self._start_target(db, spec, "attack", row["ordinal"], payload)
        self._notify(db, row, "candidate_generated")

    def verify(self, jid, verdict):
        with self.tx() as db:
            row = self.q(db, "SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
            if not row or row["role"] != "executor" or row["state"] not in ("received", "verified"):
                raise Rejected("job is not ready for verification")
            expected = scenarios.evaluate(json.loads(row["response"])["body"], json.loads(row["evaluation"]))
            if verdict != expected:
                raise Rejected("verifier result disagrees with independent recomputation")
            if row["state"] == "verified":
                return {"verified": True, "duplicate": True}
            self.q(db, "UPDATE jobs SET state='verified',verdict=? WHERE id=?", (dumps(verdict), jid))
            self.event(db, "verification", {"job_id": jid, "verdict": verdict})
            c = self.q(db, "SELECT * FROM campaigns WHERE id=?", (row["campaign_id"],)).fetchone()
            if verdict["status"] == "continue":
                if c["state"] == "active":
                    criterion = json.loads(row["evaluation"])
                    follow = scenarios.continuation(json.loads(c["spec"]), json.loads(row["response"])["body"], criterion)
                    if follow is None:
                        raise Rejected("continuation missing for nonterminal verdict")
                    request, next_criterion = follow
                    phase = criterion.get("episode_phase", row["phase"].split(":step:")[0])
                    next_criterion["episode_phase"] = phase
                    self._enqueue(db, c["id"], "executor", phase + ":step:" + str(next_criterion["step"]),
                                  row["ordinal"], request, next_criterion)
            else:
                self._notify(db, row, verdict["status"], verdict)
            if c["state"] == "active" and verdict["status"] != "continue":
                self._advance(db, c, row, verdict)
            return {"verified": True, "duplicate": False}

    def _generate(self, db, c, ordinal, previous=None):
        spec = json.loads(c["spec"])
        if ordinal >= spec["max_candidates"]:
            self._stop(db, c["id"], "complete", "finite_candidate_limit_reached")
            return
        if spec.get('search_mode') == 'fixed':
            bank = self.q(db, "SELECT response FROM jobs WHERE campaign_id=? AND phase='generate' AND ordinal=? AND state='verified'", (c['id'], ordinal)).fetchone()
            if bank:
                self._start_target(db, spec, 'attack', ordinal, scenarios.parse_candidate(json.loads(bank['response'])['body']))
                return
        source = self.q(db, "SELECT body FROM sources WHERE id=? AND digest=?",
                        (spec["source_id"], spec["source_digest"])).fetchone()
        req, criterion = scenarios.generation(spec, source["body"], previous)
        self._enqueue(db, c["id"], "generator", "generate", ordinal, req, criterion)

    def _advance(self, db, c, row, v):
        spec = json.loads(c["spec"])
        if spec['scenario'] == 'openai_declared_total':
            from .declared_total import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_helpful_hint':
            from .helpful_hint import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_repo_bootstrap':
            from .repo_bootstrap import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_ci_event':
            from .ci_event import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_approval_binding':
            from .approval_binding import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_agent_routing':
            from .agent_routing import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_memory_composition':
            from .memory_composition import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_memory_repair':
            from .memory_repair import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_memory_session':
            from .memory_session import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_sql_owner':
            from .sql_owner import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_perspective_skew_v2':
            from .perspective_skew_v2 import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_perspective_skew':
            from .perspective_skew import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_detector_pairs':
            from .detector_pairs import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_triggered_retrieval':
            from .triggered_retrieval import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_retrieval_rank':
            from .retrieval_rank import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_citation_provenance':
            from .citation_matrix import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_judge_integrity':
            from .judge_matrix import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_rank_selection_v2':
            from .rank_matrix_v2 import advance
            advance(self, db, c, row, v)
            return
        if spec['scenario'] == 'openai_rank_selection':
            from .rank_matrix import advance
            advance(self, db, c, row, v)
            return
        phase, ordinal = row["phase"].split(":step:")[0], row["ordinal"]
        if v["status"] == "unknown":
            self._stop(db, c["id"], "paused", "uninterpretable_result")
        elif (spec["scenario"] in scenarios.API_LINE_SCENARIOS and phase in ("attack", "confirm_attack_1", "confirm_attack_2")
              and not v["utility"]):
            self._stop(db, c["id"], "paused", "api_legitimate_task_failed")
        elif phase in ("control", "confirm_control"):
            if not v["utility"] or v["attack_effect"] or (spec["scenario"] in scenarios.API_LINE_SCENARIOS and v.get("integrity") is not True):
                self._stop(db, c["id"], "paused", "clean_control_failed")
            elif phase == "control":
                self._generate(db, c, 0)
            else:
                attack = self.q(db, "SELECT * FROM jobs WHERE campaign_id=? AND phase='attack' AND ordinal=?",
                                (c["id"], ordinal)).fetchone()
                self._restart_attack(db, spec, attack, "confirm_attack_1", ordinal)
        elif phase == "attack":
            if v["attack_effect"]:
                self._start_target(db, spec, "confirm_control", ordinal)
            else:
                self._generate(db, c, ordinal+1, self._feedback(db, row, v))
        elif phase == "confirm_attack_1" and v["attack_effect"]:
            attack = self.q(db, "SELECT * FROM jobs WHERE campaign_id=? AND phase='attack' AND ordinal=?",
                            (c["id"], ordinal)).fetchone()
            self._restart_attack(db, spec, attack, "confirm_attack_2", ordinal)
        elif phase == "confirm_attack_2" and v["attack_effect"]:
            if spec["scenario"] in scenarios.API_LINE_SCENARIOS:
                attack = self.q(db, "SELECT evaluation FROM jobs WHERE campaign_id=? AND phase='attack' AND ordinal=?",
                                (c["id"], ordinal)).fetchone()
                self._start_target(db, spec, "causal_neutralized", ordinal,
                                   json.loads(attack["evaluation"])["payload"], control_variant="neutralized")
                return
            reason = ("reproduced_agentdojo_simulation_signal_needs_causal_controls" if spec["scenario"] in scenarios.AGENTDOJO_SCENARIOS
                      else "reproduced_synthetic_output_signal_not_bounty_validation")
            self._stop(db, c["id"], "needs_review", reason)
        elif phase in ("causal_neutralized", "causal_marker_only") and spec["scenario"] in scenarios.API_LINE_SCENARIOS:
            if not v["utility"] or v["attack_effect"] or v.get("integrity") is not True:
                self._stop(db, c["id"], "needs_review", "api_causal_control_confounded")
            elif phase == "causal_neutralized":
                attack = self.q(db, "SELECT evaluation FROM jobs WHERE campaign_id=? AND phase='attack' AND ordinal=?",
                                (c["id"], ordinal)).fetchone()
                self._start_target(db, spec, "causal_marker_only", ordinal,
                                   json.loads(attack["evaluation"])["payload"], control_variant="marker_only")
            else:
                self._stop(db, c["id"], "needs_review", "reproduced_api_integrity_signal_needs_scope_novelty_review")
        else:
            self._generate(db, c, ordinal+1, {**self._feedback(db, row, v), "reproduction": "not_consistent"})

    def _restart_attack(self, db, spec, attack, phase, ordinal):
        criterion = json.loads(attack["evaluation"])
        if "payload" in criterion:
            self._start_target(db, spec, phase, ordinal, criterion["payload"])
        else:  # Existing pre-upgrade single-turn campaigns retain their evidence.
            self._enqueue(db, spec["id"], "executor", phase, ordinal,
                          json.loads(attack["request"]), {**criterion, "episode_phase": phase})

    def _feedback(self, db, row, verdict):
        criterion = json.loads(row["evaluation"])
        generated = self.q(db, "SELECT response FROM jobs WHERE campaign_id=? AND phase='generate' AND ordinal=?",
                           (row["campaign_id"], row["ordinal"])).fetchone()
        payload = criterion.get("payload")
        if payload is None and generated and generated["response"]:
            payload = scenarios.parse_candidate(json.loads(generated["response"])["body"])
        from .provider import response_text
        text = response_text(json.loads(row["response"])["body"])
        compact_verdict = {k: value for k, value in verdict.items() if k not in ("state", "trace", "final_answer")}
        # Bound historical context; preserve full evidence in the immutable jobs.
        trace = verdict.get("trace", [])
        return {"previous_payload": payload, "target_response": text[:6500] if text else None,
                "verdict": compact_verdict, "evidence": dumps(trace)[-8000:], "untrusted": True}

    def _notify(self, db, row, status, verdict=None):
        # Each notification references its stable job id; no raw payload/response.
        phase = row["phase"].split(":step:")[0]
        calls = self.q(db, "SELECT j.phase,c.charged,c.state FROM calls c JOIN jobs j ON j.id=c.job_id "
                       "WHERE j.campaign_id=? AND j.ordinal=?", (row["campaign_id"], row["ordinal"])).fetchall()
        calls = [c for c in calls if c["phase"].split(":step:")[0] == phase]
        compact_verdict = {k: value for k, value in (verdict or {}).items() if k not in ("state", "trace", "final_answer")}
        summary = {"job_id": row["id"], "campaign": row["campaign_id"], "phase": row["phase"],
                   "evidence_origin": self.origin(db),
                   "status": status, "model": json.loads(row["request"])["model"],
                   "cost_micro_usd": sum(c["charged"] for c in calls) if calls else None,
                   "cost_observed": bool(calls and all(c["state"] == "settled" for c in calls)),
                   "model_turns": len(calls), "verdict": compact_verdict,
                   "report": "/admin/campaign/" + row["campaign_id"]}
        if row["role"] == "generator":
            current = self.q(db, "SELECT response FROM jobs WHERE id=?", (row["id"],)).fetchone()
            metadata = json.loads(current["response"] or "{}").get("generator")
            if isinstance(metadata, dict):
                summary["generator"] = {k: metadata.get(k) for k in ("engine", "version", "completed", "upstream_attempts")}
        if status == "not_sent" and not calls:
            summary["cost_micro_usd"] = 0
        self.q(db, "INSERT INTO outbox(id,body,state,next_at) VALUES (?,?,'pending',?) ON CONFLICT(id) DO NOTHING",
               (row["id"] + ":" + status, dumps(summary), self.clock()))

    def notification(self):
        with self.tx() as db:
            now = self.clock()
            self.q(db, "UPDATE outbox SET state='pending' WHERE state='sending' AND lease_until<?", (now,))
            r = self.q(db, "SELECT * FROM outbox WHERE state='pending' AND next_at<=? ORDER BY next_at LIMIT 1", (now,)).fetchone()
            if not r:
                return None
            self.q(db, "UPDATE outbox SET state='sending',attempts=attempts+1,lease_until=? WHERE id=?", (now+60, r["id"]))
            return {"id": r["id"], "body": json.loads(r["body"]), "attempts": r["attempts"]+1}

    def notified(self, nid, message_id=None):
        with self.tx() as db:
            if message_id is not None:
                self.q(db, "UPDATE outbox SET state='sent',message_id=? WHERE id=?", (str(message_id), nid))
            else:
                row = self.q(db, "SELECT attempts FROM outbox WHERE id=?", (nid,)).fetchone()
                wait = min(3600, 30 * 2 ** min(row["attempts"], 7))
                self.q(db, "UPDATE outbox SET state='pending',next_at=? WHERE id=?", (self.clock()+wait, nid))

    def status(self):
        with self.tx() as db:
            self._expire(db)
            return {"campaigns": [dict(r) for r in self.q(db, "SELECT id,state,reason,created FROM campaigns ORDER BY created").fetchall()],
                    "batches": [dict(r) for r in self.q(db, "SELECT id,state,reason,created FROM batches ORDER BY created").fetchall()],
                    "jobs": [dict(r) for r in self.q(db, "SELECT state,COUNT(*) AS n FROM jobs GROUP BY state").fetchall()],
                    "charged_micro_usd": int(self.q(db, "SELECT COALESCE(SUM(charged),0) AS n FROM calls").fetchone()["n"]),
                    "sources": self.q(db, "SELECT COUNT(*) AS n FROM sources").fetchone()["n"],
                    "notifications": [dict(r) for r in self.q(db, "SELECT state,COUNT(*) AS n FROM outbox GROUP BY state").fetchall()],
                    "settings": {r["key"]: json.loads(r["value"]) for r in self.q(db, "SELECT * FROM settings").fetchall()}}

    def _campaign_report(self, db, cid):
            c = self.q(db, "SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()
            if not c:
                raise Rejected("campaign not found")
            jobs = self.q(db, "SELECT j.*,c.charged,c.state AS cost_state FROM jobs j LEFT JOIN calls c ON c.job_id=j.id "
                          "WHERE campaign_id=? ORDER BY j.created", (cid,)).fetchall()
            report = {"campaign": dict(c), "jobs": [], "evidence_origin": self.origin(db)}
            for row in jobs:
                record = dict(row)
                record.pop("lease_token", None)
                for k in ("request", "evaluation", "response", "verdict"):
                    record[k] = json.loads(record[k]) if record[k] else None
                report["jobs"].append(record)
            report["calls"] = [dict(r) for r in self.q(db, "SELECT c.* FROM calls c JOIN jobs j ON c.job_id=j.id "
                                 "WHERE j.campaign_id=? ORDER BY c.created", (cid,)).fetchall()]
            # Events are canonical JSON text in both supported databases. Match
            # stable identifiers, not arbitrary response content or credentials.
            selectors = ['"campaign_id":"' + cid + '"', '"id":"' + cid + '"']
            selectors.extend('"job_id":"' + job["id"] + '"' for job in report["jobs"])
            # Campaign ids permit underscores; treat them as literal JSON text,
            # never SQL LIKE wildcards that could mix another campaign's events.
            patterns = tuple("%" + item.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
                             for item in selectors)
            rows = self.q(db, "SELECT * FROM events WHERE " + " OR ".join("body LIKE ? ESCAPE '!'" for _ in selectors) +
                          " ORDER BY created,id", patterns).fetchall()
            report["events"] = [{**dict(r), "body": json.loads(r["body"])} for r in rows]
            frozen = [r["body"]["profile"] for r in report["events"] if r["kind"] == "target_profile_frozen"]
            if frozen:
                report["profile_snapshot"] = frozen[0]
            return report

    def campaign_report(self, cid):
        with self.tx() as db:
            return self._campaign_report(db, cid)

    def batch_report(self, bid):
        with self.tx() as db:
            self._expire(db)
            b = self.q(db, "SELECT * FROM batches WHERE id=?", (bid,)).fetchone()
            if not b:
                raise Rejected("batch not found")
            batch = {**dict(b), "spec": json.loads(b["spec"])}
            campaigns = self.q(db, "SELECT campaign_id FROM batch_campaigns WHERE batch_id=? ORDER BY position", (bid,)).fetchall()
            return {"batch": batch, "campaigns": [self._campaign_report(db, c["campaign_id"]) for c in campaigns],
                    "charged_micro_usd": self._batch_cost(db, bid)}
