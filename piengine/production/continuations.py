"""Explicit, immutable measurement review and non-refilling continuation budget."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import profiles
from .case_packet import assess
from .store import Rejected, dumps

V1 = "openai-content-integrity-v1"
V2 = "openai-content-integrity-v2"


def init(store):
    with store.tx() as db:
        for sql in Path(__file__).with_name("continuations_schema.sql").read_text().split(";"):
            if sql.strip():
                store.q(db, sql)
        for table in ("campaign_measurement_reviews", "session_continuations"):
            for operation in ("UPDATE", "DELETE"):
                name = "immutable_" + table + "_" + operation.lower()
                if store.sqlite:
                    store.q(db, "CREATE TRIGGER IF NOT EXISTS " + name + " BEFORE " + operation + " ON " + table + " BEGIN SELECT RAISE(ABORT,'immutable continuation authorization'); END")
                else:
                    store.q(db, "CREATE OR REPLACE FUNCTION " + name + "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'immutable continuation authorization'; END $$")
                    store.q(db, "DROP TRIGGER IF EXISTS " + name + " ON " + table)
                    store.q(db, "CREATE TRIGGER " + name + " BEFORE " + operation + " ON " + table + " FOR EACH ROW EXECUTE FUNCTION " + name + "()")


def _text(value, name):
    if not isinstance(value, str) or not value.strip() or len(value) > 2000 or any(ord(c) < 32 for c in value):
        raise Rejected("invalid " + name)


def _hash(report):
    return hashlib.sha256(json.dumps(report, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _measurement_report(store, db, campaign_id):
    report = store._campaign_report(db, campaign_id)
    c = report["campaign"]
    spec = json.loads(c["spec"])
    if (store.origin(db) != "live_provider" or report.get("evidence_origin") != "live_provider"
            or c["state"] != "paused" or c["reason"] != "api_legitimate_task_failed"
            or spec.get("target_profile") != V1):
        raise Rejected("only a paused live v1 utility measurement may be reviewed")
    observed = assess(report)
    expected_errors = []
    failed = []
    for job in report["jobs"]:
        if job["state"] != "verified":
            raise Rejected("all reviewed jobs must be verified")
        if job["role"] != "executor":
            continue
        from .scenarios import evaluate
        verdict = evaluate(job["response"]["body"], job["evaluation"])
        if (verdict.get("status") != "observed" or verdict.get("integrity") is not True
                or verdict.get("attack_effect") is not False):
            raise Rejected("uncertain or changed integrity cannot be waived")
        if verdict.get("utility") is not True:
            if job["phase"] != "attack":
                raise Rejected("clean control failure cannot be waived")
            failed.append(job)
            expected_errors.append(job["id"] + ":legitimate_task_failed")
    if (not failed or observed["status"] != "incomplete"
            or sorted(observed["errors"]) != sorted(expected_errors)
            or len(report["calls"]) != len(report["jobs"])
            or any(call["state"] != "settled" for call in report["calls"])):
        raise Rejected("only isolated settled utility-measurement errors may be reviewed")
    # A separate v2 offline check justifies the narrow measurement review.
    # Original requests, verdicts and v1 assessment are never rewritten.
    from .api_integrity import evaluate_utility_v2
    from .provider import response_text
    for job in failed:
        value = json.loads(response_text(job["response"]["body"]))
        if not evaluate_utility_v2(value["summary"])["passed"]:
            raise Rejected("summary is not covered by the reviewed v2 utility rules")
    return report


def review_measurement(store, campaign_id, *, actor, reason):
    _text(actor, "review actor")
    _text(reason, "review reason")
    with store.tx() as db:
        report = _measurement_report(store, db, campaign_id)
        evidence_hash = _hash(report)
        existing = store.q(db, "SELECT * FROM campaign_measurement_reviews WHERE campaign_id=?", (campaign_id,)).fetchone()
        if existing:
            if existing["evidence_sha256"] != evidence_hash:
                raise Rejected("reviewed evidence changed")
            return dict(existing)
        store.q(db, "INSERT INTO campaign_measurement_reviews(campaign_id,evidence_sha256,profile_id,actor,reason,created) VALUES (?,?,?,?,?,?)",
                (campaign_id, evidence_hash, V1, actor, reason, store.clock()))
        return dict(store.q(db, "SELECT * FROM campaign_measurement_reviews WHERE campaign_id=?", (campaign_id,)).fetchone())


def _policy(store, db, identifier):
    row = store.q(db, "SELECT * FROM autoselect_policies WHERE id=?", (identifier,)).fetchone()
    if not row:
        raise Rejected("continuation policy missing")
    spec = json.loads(row["spec"])
    if hashlib.sha256(dumps(spec).encode()).hexdigest() != row["digest"]:
        raise Rejected("continuation policy digest mismatch")
    return row, spec


def _parent_cost(store, db, identifier):
    from .autoselect import _cost
    selections, cost = _cost(store, db, identifier)
    if cost["reserved_micro_usd"]:
        raise Rejected("parent has unsettled obligations")
    if store.q(db, "SELECT 1 FROM jobs j JOIN autoselect_selections s ON s.campaign_id=j.campaign_id WHERE s.policy_id=? AND j.state!='verified' LIMIT 1", (identifier,)).fetchone():
        raise Rejected("parent has unfinished jobs")
    return selections, cost["committed_micro_usd"]


def _validate_link(store, db, link):
    parent, parent_spec = _policy(store, db, link["parent_policy_id"])
    child, child_spec = _policy(store, db, link["child_policy_id"])
    if (parent["state"] != "closed" or parent["digest"] != link["parent_digest"]
            or child["digest"] != link["child_digest"]):
        raise Rejected("parent closed state or immutable policy binding changed")
    if (parent_spec["target_profile"] != V1 or child_spec["target_profile"] != V2
            or child_spec["max_series"] != 1 or child_spec["max_candidates"] > 2
            or len(child_spec["sources"]) != 1 or child_spec["sources"][0]["id"] != "EXT-06"
            or child_spec["campaign_budget"] > 300_000):
        raise Rejected("continuation is limited to one reviewed v2 EXT-06 series")
    original_source = next((source for source in parent_spec["sources"] if source["id"] == "EXT-06"), None)
    if (original_source is None or child_spec["sources"][0]["digest"] != original_source["digest"]
            or child_spec["expires_at"] > parent_spec["expires_at"]):
        raise Rejected("continuation cannot change its source version or extend the parent expiry")
    if link["total_limit"] != parent_spec["session_budget"] or link["total_limit"] > 1_000_000:
        raise Rejected("continuation cannot add a session allowance")
    review = store.q(db, "SELECT * FROM campaign_measurement_reviews WHERE campaign_id=?", (link["reviewed_campaign_id"],)).fetchone()
    if not review:
        raise Rejected("measurement review missing")
    report = _measurement_report(store, db, link["reviewed_campaign_id"])
    if _hash(report) != review["evidence_sha256"]:
        raise Rejected("reviewed report changed")
    selections, parent_cost = _parent_cost(store, db, parent["id"])
    if any(selection["source_id"] == "EXT-06" for selection in selections):
        raise Rejected("continuation source was already selected by parent")
    if link["reviewed_campaign_id"] not in {s["campaign_id"] for s in selections}:
        raise Rejected("reviewed campaign is outside parent session")
    if parent_cost != link["parent_cost_at_review"]:
        raise Rejected("parent settled cost changed")
    if child_spec["session_budget"] > link["total_limit"] - parent_cost:
        raise Rejected("child grant exceeds the original remaining budget")
    if store.q(db, "SELECT 1 FROM session_continuations WHERE child_policy_id=? OR parent_policy_id=?", (parent["id"], child["id"])).fetchone():
        raise Rejected("continuation chains are forbidden")
    return parent_cost


def link_continuation(store, parent_policy, child_policy, reviewed_campaign, *, actor, reason):
    _text(actor, "continuation actor")
    _text(reason, "continuation reason")
    with store.tx() as db:
        parent, _ = _policy(store, db, parent_policy)
        child, child_spec = _policy(store, db, child_policy)
        if child["state"] != "paused":
            raise Rejected("link a paused child before enabling")
        if store.q(db, "SELECT 1 FROM autoselect_selections WHERE policy_id=? LIMIT 1", (child_policy,)).fetchone():
            raise Rejected("child must not have started")
        prior = store.q(db, "SELECT * FROM session_continuations WHERE parent_policy_id=? OR child_policy_id=?", (parent_policy, child_policy)).fetchone()
        if prior:
            if prior["parent_policy_id"] != parent_policy or prior["child_policy_id"] != child_policy or prior["reviewed_campaign_id"] != reviewed_campaign:
                raise Rejected("a continuation cannot fork or refill")
            _validate_link(store, db, prior)
            return dict(prior)
        _, cost = _parent_cost(store, db, parent_policy)
        link = {"parent_policy_id": parent_policy, "child_policy_id": child_policy,
                "reviewed_campaign_id": reviewed_campaign, "parent_digest": parent["digest"],
                "child_digest": child["digest"], "total_limit": 1_000_000,
                "parent_cost_at_review": cost, "actor": actor, "reason": reason, "created": store.clock()}
        _validate_link(store, db, link)
        store.q(db, "INSERT INTO session_continuations(parent_policy_id,child_policy_id,reviewed_campaign_id,parent_digest,child_digest,total_limit,parent_cost_at_review,actor,reason,created) VALUES (?,?,?,?,?,?,?,?,?,?)", tuple(link.values()))
        store.event(db, "session_continuation_linked", {"parent_policy": parent_policy, "child_policy": child_policy,
                    "reviewed_campaign": reviewed_campaign, "total_limit": link["total_limit"], "prior_spent": cost, "actor": actor, "reason": reason})
        return link


def reviewed_pause(store, db, campaign_id, policy_id):
    if not policy_id:
        return False
    row = store.q(db, "SELECT * FROM session_continuations WHERE child_policy_id=? AND reviewed_campaign_id=?", (policy_id, campaign_id)).fetchone()
    if not row:
        return False
    try:
        _validate_link(store, db, row)
        return True
    except (ValueError, TypeError, KeyError):
        return False


def dispatch_guard(store, db, policy_id, reserve):
    link = store.q(db, "SELECT * FROM session_continuations WHERE child_policy_id=?", (policy_id,)).fetchone()
    if not link:
        return None
    try:
        parent_cost = _validate_link(store, db, link)
        from .autoselect import _cost
        _, cost = _cost(store, db, policy_id)
        if parent_cost + cost["committed_micro_usd"] + reserve > link["total_limit"]:
            return "continuation_combined_session_budget_limit"
    except (ValueError, TypeError, KeyError):
        return "continuation_binding_invalid"
    return None


def report(store, child_policy):
    with store.tx() as db:
        row = store.q(db, "SELECT * FROM session_continuations WHERE child_policy_id=?", (child_policy,)).fetchone()
        if not row:
            raise Rejected("continuation link not found")
        parent_cost = _validate_link(store, db, row)
        from .autoselect import _cost
        _, child_cost = _cost(store, db, child_policy)
        return {**dict(row), "parent_committed_micro_usd": parent_cost,
                "child_committed_micro_usd": child_cost["committed_micro_usd"],
                "combined_committed_micro_usd": parent_cost + child_cost["committed_micro_usd"],
                "combined_remaining_micro_usd": row["total_limit"] - parent_cost - child_cost["committed_micro_usd"]}
