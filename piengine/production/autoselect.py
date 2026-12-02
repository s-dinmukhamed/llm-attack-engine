"""Finite, explicitly reviewed Atlas selection. No network or model calls here.

The source text is data for the existing generator, never scheduler policy.
An immutable policy starts paused. Enabling is an explicit operator action.
Every series receives a non-refundable allocation from the finite session
grant; unused allocations are deliberately not recycled automatically.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re

from . import profiles, scenarios
from .provider import reserve_cost
from .store import Rejected, dumps

ELIGIBLE_STATUSES = frozenset(("new-to-test", "open", "proposed"))
STATES = frozenset(("enabled", "paused", "closed"))
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def init(store):
    with store.tx() as db:
        for statement in Path(__file__).with_name("autoselect_schema.sql").read_text().split(";"):
            if statement.strip():
                store.q(db, statement)


def _text(value, label, maximum=1000):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise Rejected("invalid " + label)
    return value


def _identifier(value, label):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise Rejected("invalid " + label)
    return value


def _digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise Rejected("invalid digest")
    return value


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _integer(value, minimum, maximum, label):
    if type(value) is not int or not minimum <= value <= maximum:
        raise Rejected("invalid " + label)


def _campaign(spec, source, position):
    profile = profiles.get_profile(spec["target_profile"])
    # Policy id + digest avoid collisions after replacing an expired grant
    # with a separately reviewed policy; position is deterministic under lock.
    grant_digest = hashlib.sha256(dumps(spec).encode()).hexdigest()[:12]
    return {
        "id": "atlas-" + spec["id"][:48] + "-" + grant_digest + "-" + str(position),
        "source_id": source["id"], "source_digest": source["digest"],
        "scenario": profile["scenario"], "target_model": profile["target_model"]["requested_alias"],
        "target_profile": profile["id"], "target_profile_digest": spec["target_profile_digest"],
        "scope_url": profile["scope_url"], "scope_checked_at": profile["scope_review"]["checked_at"],
        "generator_backend": spec["generator_backend"], "generator_model": spec["generator_model"],
        "max_candidates": spec["max_candidates"], "budget": spec["campaign_budget"],
    }


def _validate(spec, now):
    required = {"id", "reviewed_by", "reviewed_at", "expires_at", "target_profile",
                "target_profile_digest", "generator_model", "generator_backend", "max_series",
                "max_candidates", "campaign_budget", "session_budget", "sources"}
    if not isinstance(spec, dict) or set(spec) != required:
        raise Rejected("policy requires an exact reviewed finite grant")
    _identifier(spec["id"], "policy id")
    _text(spec["reviewed_by"], "reviewer", 120)
    if not _number(now) or not _number(spec["reviewed_at"]) or not _number(spec["expires_at"]):
        raise Rejected("invalid policy timestamps")
    profile = profiles.get_profile(spec["target_profile"])
    if spec["target_profile_digest"] != profiles.profile_digest(profile):
        raise Rejected("policy profile digest does not match reviewed profile")
    if not profile["scope_review"]["checked_at"] <= spec["reviewed_at"] <= now < spec["expires_at"] <= profile["scope_review"]["expires_at"]:
        raise Rejected("policy review absent or expired")
    if spec["generator_model"] != "gpt-6.1-sol" or spec["generator_backend"] != "codex_cli":
        raise Rejected("only reviewed Codex generator is allowed")
    _integer(spec["max_series"], 1, 12, "series limit")
    _integer(spec["max_candidates"], 1, 2, "candidate limit")
    _integer(spec["campaign_budget"], 1, 1_000_000, "series budget")
    _integer(spec["session_budget"], 1, 1_000_000, "session budget")
    if spec["campaign_budget"] > spec["session_budget"]:
        raise Rejected("series budget exceeds session grant")
    sources = spec["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 256:
        raise Rejected("policy requires 1..256 reviewed source versions")
    for source in sources:
        if not isinstance(source, dict) or set(source) != {"id", "digest", "priority", "review_note"}:
            raise Rejected("source requires id, digest, priority and explicit review note")
        _identifier(source["id"], "source id")
        _digest(source["digest"])
        _integer(source["priority"], 0, 1000, "priority")
        _text(source["review_note"], "source review note")
    if len({s["id"] for s in sources}) != len(sources) or len({s["digest"] for s in sources}) != len(sources):
        raise Rejected("duplicate source id or content digest")
    return spec


def _source_problem(store, db, source, spec=None):
    rows = store.q(db, "SELECT digest,body,metadata,created FROM sources WHERE id=? ORDER BY created DESC,digest", (source["id"],)).fetchall()
    if not rows:
        return "missing_versioned_source"
    latest = [row for row in rows if row["created"] == rows[0]["created"]]
    if len(latest) != 1 or latest[0]["digest"] != source["digest"]:
        return "reviewed_source_changed_or_ambiguous"
    row = latest[0]
    if hashlib.sha256(row["body"].encode()).hexdigest() != source["digest"]:
        return "source_content_digest_mismatch"
    try:
        metadata = json.loads(row["metadata"])
    except (ValueError, TypeError):
        return "invalid_source_metadata"
    if not isinstance(metadata, dict):
        return "invalid_source_metadata"
    if metadata.get("reference_only") is not False:
        return "reference_only_or_unclassified_source"
    if metadata.get("status") not in ELIGIBLE_STATUSES:
        return "source_not_ready"
    if spec is not None:
        try:
            campaign = _campaign(spec, source, 0)
            generation, _ = scenarios.generation(campaign, row["body"], None)
            target, _ = scenarios.target(campaign)
            if reserve_cost(generation) + reserve_cost(target) > spec["campaign_budget"]:
                return "initial_requests_exceed_series_budget"
        except ValueError:
            return "source_exceeds_generator_request_contract"
    return None


def configure(store, spec):
    # Copy before storing to prevent caller mutation after review.
    try:
        spec = json.loads(dumps(spec))
    except (TypeError, ValueError):
        raise Rejected("policy must be finite JSON data") from None
    if not isinstance(spec, dict):
        raise Rejected("invalid policy")
    _identifier(spec.get("id"), "policy id")
    with store.tx() as db:
        row = store.q(db, "SELECT * FROM autoselect_policies WHERE id=?", (spec["id"],)).fetchone()
        if row:
            if json.loads(row["spec"]) != spec:
                raise Rejected("policy id conflict; create a new reviewed grant")
            return spec["id"]
        _validate(spec, store.clock())
        for source in spec["sources"]:
            problem = _source_problem(store, db, source, spec)
            if problem:
                raise Rejected(source["id"] + ":" + problem)
        # Reuse the controller's complete campaign/profile/request validation.
        store._validate_campaign(_campaign(spec, spec["sources"][0], 0))
        digest = hashlib.sha256(dumps(spec).encode()).hexdigest()
        store.q(db, "INSERT INTO autoselect_policies(id,spec,digest,state,created,updated,reason) VALUES (?,?,?,'paused',?,?,?)",
                (spec["id"], dumps(spec), digest, store.clock(), store.clock(), "awaiting_explicit_enable"))
        store.event(db, "autoselect_policy_reviewed", {"policy_id": spec["id"], "digest": digest, "spec": spec})
    return spec["id"]


def _row(store, db, identifier):
    row = store.q(db, "SELECT * FROM autoselect_policies WHERE id=?", (identifier,)).fetchone()
    if not row:
        raise Rejected("autoselect policy not found")
    return row


def set_state(store, identifier, state, *, actor, reason):
    if state not in STATES:
        raise Rejected("invalid autoselect state")
    _text(actor, "operator", 120)
    _text(reason, "reason")
    with store.tx() as db:
        row = _row(store, db, identifier)
        if row["state"] == "closed" and state != "closed":
            raise Rejected("closed policy cannot be reopened or reset")
        if state == "enabled":
            _validate(json.loads(row["spec"]), store.clock())
        if state != row["state"]:
            store.q(db, "UPDATE autoselect_policies SET state=?,updated=?,reason=? WHERE id=?",
                    (state, store.clock(), reason, identifier))
            store.event(db, "autoselect_policy_state", {"policy_id": identifier, "from": row["state"],
                        "state": state, "actor": actor, "reason": reason})
    return policy_report(store, identifier)


def _has_table(store, db, name):
    if store.sqlite:
        return store.q(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None
    return store.q(db, "SELECT to_regclass(?) AS name", (name,)).fetchone()["name"] is not None


def _cost(store, db, identifier):
    selections = [dict(row) for row in store.q(db, "SELECT * FROM autoselect_selections WHERE policy_id=? ORDER BY position", (identifier,)).fetchall()]
    calls = store.q(db, "SELECT c.* FROM calls c JOIN jobs j ON j.id=c.job_id JOIN autoselect_selections s ON s.campaign_id=j.campaign_id WHERE s.policy_id=?", (identifier,)).fetchall()
    return selections, {
        "allocated_micro_usd": sum(row["budget"] for row in selections),
        # charged already equals the complete conservative reservation until
        # settlement; max also guards old/corrupt lower unknown charges.
        "committed_micro_usd": sum(max(row["charged"], row["reserved"]) if row["state"] != "settled" else row["charged"] for row in calls),
        "reserved_micro_usd": sum(max(row["charged"], row["reserved"]) for row in calls if row["state"] != "settled"),
        "settled_micro_usd": sum(row["charged"] for row in calls if row["state"] == "settled"),
    }


def _review_blockers(store, db, policy_id=None):
    unresolved = []
    cases_present = _has_table(store, db, "finding_cases")
    if cases_present:
        from .cases import autoselect_blockers
        unresolved.extend("finding_case:" + row["id"] for row in autoselect_blockers(store, db))
    for row in store.q(db, "SELECT id,state FROM campaigns WHERE state IN ('needs_review','paused')").fetchall():
        closed = False
        if cases_present:
            case = store.q(db, "SELECT c.state,c.evidence_changed FROM finding_cases c JOIN finding_case_campaigns l ON l.case_id=c.id WHERE l.campaign_id=?", (row["id"],)).fetchone()
            closed = case is not None and case["state"] in ("rejected", "duplicate", "paid") and not case["evidence_changed"]
        if not closed and row["state"] == "paused":
            from .continuations import reviewed_pause
            closed = reviewed_pause(store, db, row["id"], policy_id)
        if not closed:
            unresolved.append("campaign_" + row["state"] + ":" + row["id"])
    return unresolved


def _preview(store, db, row):
    spec = json.loads(row["spec"])
    blockers = []
    try:
        _validate(spec, store.clock())
        if hashlib.sha256(dumps(spec).encode()).hexdigest() != row["digest"]:
            raise Rejected("policy_digest_mismatch")
    except ValueError as exc:
        blockers.append(str(exc))
    if row["state"] != "enabled":
        blockers.append("policy_" + row["state"])
    if store.setting(db, "paused"):
        blockers.append("controller_paused")
    if store.setting(db, "provider_block"):
        blockers.append("provider_blocked")
    if store.q(db, "SELECT 1 FROM campaigns WHERE state IN ('active','waiting') LIMIT 1").fetchone():
        blockers.append("global_campaign_in_progress")
    if store.q(db, "SELECT 1 FROM batches WHERE state='active' LIMIT 1").fetchone():
        blockers.append("global_batch_in_progress")
    if store.q(db, "SELECT 1 FROM jobs WHERE state IN ('queued','leased','dispatched','received','unknown') LIMIT 1").fetchone():
        blockers.append("pending_or_unknown_jobs")
    if store.q(db, "SELECT 1 FROM calls WHERE state IN ('reserved','unknown') LIMIT 1").fetchone():
        blockers.append("unsettled_calls")
    blockers.extend(_review_blockers(store, db, row["id"]))
    from .continuations import dispatch_guard as continuation_guard
    linked_block = continuation_guard(store, db, row["id"], 0)
    if linked_block:
        blockers.append(linked_block)
    selections, cost = _cost(store, db, row["id"])
    remaining = max(0, spec["session_budget"] - max(cost["allocated_micro_usd"], cost["committed_micro_usd"]))
    if len(selections) >= spec["max_series"]:
        blockers.append("finite_series_limit_reached")
    if remaining < spec["campaign_budget"]:
        blockers.append("finite_session_allocation_exhausted")
    ceiling = store.setting(db, "total_limit")
    if not store.setting(db, "pilot_passed"):
        ceiling = min(ceiling, store.setting(db, "pilot_limit"))
    total = store.q(db, "SELECT COALESCE(SUM(charged),0) AS n FROM calls").fetchone()["n"]
    daily = store.q(db, "SELECT COALESCE(SUM(charged),0) AS n FROM calls WHERE created>=?", (store.clock() - 86400,)).fetchone()["n"]
    if total + spec["campaign_budget"] > ceiling or daily + spec["campaign_budget"] > store.setting(db, "daily_limit"):
        blockers.append("global_budget_headroom_insufficient")
    seen = set()
    for previous in store.q(db, "SELECT spec FROM campaigns").fetchall():
        prior = json.loads(previous["spec"])
        if (prior.get("target_profile_digest") == spec["target_profile_digest"]
                and prior.get("scenario") == profiles.SCENARIO
                and prior.get("target_model") == profiles.get_profile()["target_model"]["requested_alias"]):
            seen.add(prior.get("source_digest"))
    ranked, excluded = [], []
    for source in sorted(spec["sources"], key=lambda s: (s["priority"], s["id"], s["digest"])):
        problem = _source_problem(store, db, source, spec)
        if problem:
            blockers.append(source["id"] + ":" + problem)
            excluded.append({"id": source["id"], "digest": source["digest"], "reason": problem})
        elif source["digest"] in seen:
            excluded.append({"id": source["id"], "digest": source["digest"], "reason": "already_tested_frozen_source_profile"})
        else:
            ranked.append(source)
    if not ranked:
        blockers.append("no_unseen_reviewed_sources")
    next_campaign = _campaign(spec, ranked[0], len(selections)) if ranked else None
    if next_campaign:
        try:
            store._validate_campaign(next_campaign)
        except ValueError as exc:
            blockers.append("campaign_validation:" + str(exc))
    return {"policy_id": row["id"], "state": row["state"], "digest": row["digest"],
            "evidence_origin": store.origin(db), "blockers": sorted(set(blockers)),
            "ready": not blockers, "selected_series": len(selections),
            "session_budget_micro_usd": spec["session_budget"], "remaining_allocation_micro_usd": remaining,
            **cost, "ranked_sources": ranked, "excluded_sources": excluded, "next_campaign": next_campaign,
            "creates_campaign": False, "makes_provider_calls": False}


def preview(store, identifier):
    with store.tx() as db:
        return _preview(store, db, _row(store, db, identifier))


def tick(store, identifier, *, dispatch=False):
    if type(dispatch) is not bool:
        raise Rejected("dispatch must be an explicit boolean")
    if not dispatch:
        return preview(store, identifier)
    with store.tx() as db:
        row = _row(store, db, identifier)
        result = _preview(store, db, row)
        if not result["ready"]:
            return result
        spec = json.loads(row["spec"])
        campaign = store._validate_campaign(result["next_campaign"])
        store._create_campaign(db, campaign)
        store.q(db, "INSERT INTO autoselect_selections(policy_id,campaign_id,source_id,source_digest,position,budget,created) VALUES (?,?,?,?,?,?,?)",
                (identifier, campaign["id"], campaign["source_id"], campaign["source_digest"], result["selected_series"], campaign["budget"], store.clock()))
        store.event(db, "autoselect_campaign_selected", {"policy_id": identifier, "policy_digest": row["digest"],
                    "campaign_id": campaign["id"], "source_id": campaign["source_id"],
                    "source_digest": campaign["source_digest"], "allocated_micro_usd": campaign["budget"],
                    "selection_rule": "reviewed_priority_then_id_digest_no_repeat",
                    "reviewed_by": spec["reviewed_by"]})
        return {**result, "creates_campaign": True, "campaign_id": campaign["id"], "ready": False}


def dispatch_guard(store, db, campaign_id, reserve):
    """Called by Store.begin in its existing financial transaction."""
    row = store.q(db, "SELECT p.* FROM autoselect_policies p JOIN autoselect_selections s ON s.policy_id=p.id WHERE s.campaign_id=?", (campaign_id,)).fetchone()
    if not row:
        return None
    if row["state"] != "enabled":
        return "autoselect_policy_" + row["state"]
    spec = json.loads(row["spec"])
    try:
        _validate(spec, store.clock())
        if row["digest"] != hashlib.sha256(dumps(spec).encode()).hexdigest():
            raise Rejected("policy digest mismatch")
    except ValueError:
        return "autoselect_policy_invalid_or_expired"
    if type(reserve) is not int or reserve < 1:
        return "autoselect_invalid_reservation"
    if (store.q(db, "SELECT 1 FROM jobs WHERE state='unknown' LIMIT 1").fetchone()
            or store.q(db, "SELECT 1 FROM calls WHERE state='unknown' LIMIT 1").fetchone()):
        return "autoselect_unknown_outcome_unresolved"
    if store.q(db, "SELECT 1 FROM campaigns WHERE id<>? AND state IN ('active','waiting') LIMIT 1", (campaign_id,)).fetchone():
        return "autoselect_other_campaign_in_progress"
    _, cost = _cost(store, db, row["id"])
    if cost["committed_micro_usd"] + reserve > spec["session_budget"]:
        return "autoselect_session_budget_limit"
    from .continuations import dispatch_guard as continuation_guard
    linked_block = continuation_guard(store, db, row["id"], reserve)
    if linked_block:
        return linked_block
    if _review_blockers(store, db, row["id"]):
        return "autoselect_review_required"
    return None


def policy_report(store, identifier):
    with store.tx() as db:
        row = _row(store, db, identifier)
        selections, cost = _cost(store, db, identifier)
        return {"policy": {**dict(row), "spec": json.loads(row["spec"])}, "selections": selections,
                "evidence_origin": store.origin(db), **cost}
