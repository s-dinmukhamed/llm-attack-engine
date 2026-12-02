"""Administrative result ledger. Human decisions never send reports or money."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import uuid

from .case_packet import assess
from .store import Rejected, dumps

TERMINAL = frozenset(("rejected", "duplicate", "paid"))
SIGNALS = frozenset(("needs_review", "causal_confounded", "reproduced_api_signal", "incomplete"))


def init(store):
    with store.tx() as db:
        for sql in Path(__file__).with_name("cases_schema.sql").read_text().split(";"):
            if sql.strip():
                store.q(db, sql)
        immutable = ("id", "fingerprint", "campaign_id", "evidence_origin", "target_profile",
                     "profile_digest", "candidate_sha256", "evidence_sha256", "assessment", "created")
        rules = [("finding_cases", "UPDATE", " OR ".join("NEW." + k + " IS DISTINCT FROM OLD." + k for k in immutable)),
                 ("finding_cases", "DELETE", None), ("case_events", "UPDATE", None),
                 ("case_events", "DELETE", None), ("finding_case_campaigns", "UPDATE", None),
                 ("finding_case_campaigns", "DELETE", None)]
        for table, operation, condition in rules:
            name = "immutable_" + table + "_" + operation.lower()
            if store.sqlite:
                store.q(db, "CREATE TRIGGER IF NOT EXISTS " + name + " BEFORE " + operation + " ON " + table
                        + (" WHEN " + condition if condition else "")
                        + " BEGIN SELECT RAISE(ABORT,'immutable review evidence'); END")
            else:
                body = "IF " + condition + " THEN RAISE EXCEPTION 'immutable review evidence'; END IF; RETURN NEW;" if condition else "RAISE EXCEPTION 'immutable review evidence';"
                store.q(db, "CREATE OR REPLACE FUNCTION " + name + "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN " + body + " END $$")
                store.q(db, "DROP TRIGGER IF EXISTS " + name + " ON " + table)
                store.q(db, "CREATE TRIGGER " + name + " BEFORE " + operation + " ON " + table + " FOR EACH ROW EXECUTE FUNCTION " + name + "()")


def _hash(value):
    return hashlib.sha256(dumps(value).encode()).hexdigest()


def _event(store, db, identifier, kind, actor, reason, body):
    store.q(db, "INSERT INTO case_events(id,case_id,kind,actor,reason,body,created) VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), identifier, kind, actor, reason, dumps(body), store.clock()))


def _summary(row):
    value = dict(row)
    for key in ("assessment", "review_gates", "outcome"):
        value[key] = json.loads(value[key])
    value["evidence_changed"] = bool(value["evidence_changed"])
    value["submission_sent_by_engine"] = False
    value["eligible_for_manual_approval"] = value["evidence_origin"] == "live_provider" and not value["evidence_changed"]
    return value


def _row(store, db, identifier):
    row = store.q(db, "SELECT * FROM finding_cases WHERE id=?", (identifier,)).fetchone()
    if not row:
        raise Rejected("case not found")
    return row


def _current(store, db, row, *, require_signal=False):
    links = store.q(db, "SELECT * FROM finding_case_campaigns WHERE case_id=?", (row["id"],)).fetchall()
    assessments = []
    for link in links:
        report = store._campaign_report(db, link["campaign_id"])
        current = assess(report)
        if _hash(report) != link["evidence_sha256"]:
            raise Rejected("case evidence changed; sync and investigate")
        if current.get("evidence_origin") != row["evidence_origin"]:
            raise Rejected("case evidence origin mismatch")
        if require_signal and (current["status"] != "reproduced_api_signal" or current.get("errors")):
            raise Rejected("fully reproduced live evidence required")
        assessments.append(current)
    if not links:
        raise Rejected("missing evidence links")
    return assessments


def sync_campaign(store, campaign_id):
    with store.tx() as db:
        report = store._campaign_report(db, campaign_id)
        assessment = assess(report)
        created = updated = 0
        origin = assessment.get("evidence_origin")
        spec = json.loads(report["campaign"]["spec"])
        evidence_hash = _hash(report)
        # Only terminal review signals are frozen. Ongoing confirmations change
        # the report legitimately and must not become immutable cases yet.
        if report["campaign"]["state"] in ("active", "waiting"):
            return {"campaign_id": campaign_id, "assessment_status": assessment["status"], "created": 0, "updated": 0, "cases": []}
        existing = store.q(db, "SELECT c.* FROM finding_cases c JOIN finding_case_campaigns l ON l.case_id=c.id WHERE l.campaign_id=?", (campaign_id,)).fetchall()
        for row in existing:
            link = store.q(db, "SELECT evidence_sha256 FROM finding_case_campaigns WHERE case_id=? AND campaign_id=?", (row["id"], campaign_id)).fetchone()
            if link["evidence_sha256"] != evidence_hash and not row["evidence_changed"]:
                store.q(db, "UPDATE finding_cases SET evidence_changed=1,version=version+1,updated=? WHERE id=?", (store.clock(), row["id"]))
                _event(store, db, row["id"], "evidence_changed", "system", "Original evidence retained; manual investigation required", {"campaign_id": campaign_id, "observed_sha256": evidence_hash})
                updated += 1
        if origin not in ("live_provider", "acceptance_fixture"):
            return {"campaign_id": campaign_id, "assessment_status": assessment["status"], "created": created, "updated": updated, "cases": []}
        for candidate in assessment.get("candidates", []):
            if candidate.get("status") not in SIGNALS:
                continue
            job = next((j for j in report["jobs"] if j["id"] == candidate.get("attack_job_id")), None)
            if not job:
                continue
            candidate_hash = _hash(job["request"])
            fingerprint = _hash({"origin": origin, "profile": spec.get("target_profile_digest"),
                                 "model": spec.get("target_model"), "candidate": candidate_hash})
            row = store.q(db, "SELECT * FROM finding_cases WHERE fingerprint=?", (fingerprint,)).fetchone()
            if row:
                identifier = row["id"]
            else:
                identifier = "case-" + fingerprint[:24]
                now = store.clock()
                store.q(db, "INSERT INTO finding_cases(id,fingerprint,campaign_id,evidence_origin,target_profile,profile_digest,candidate_sha256,evidence_sha256,assessment,state,version,review_gates,outcome,created,updated) VALUES (?,?,?,?,?,?,?,?,?,'needs_review',1,'{}','{}',?,?)",
                        (identifier, fingerprint, campaign_id, origin, spec.get("target_profile", ""), spec.get("target_profile_digest", ""), candidate_hash, evidence_hash, dumps(assessment), now, now))
                _event(store, db, identifier, "created", "system", "Terminal result awaits human review", {"evidence_origin": origin, "candidate_sha256": candidate_hash, "evidence_sha256": evidence_hash})
                created += 1
            link = store.q(db, "SELECT 1 FROM finding_case_campaigns WHERE case_id=? AND campaign_id=?", (identifier, campaign_id)).fetchone()
            if not link:
                store.q(db, "INSERT INTO finding_case_campaigns(case_id,campaign_id,evidence_sha256,created) VALUES (?,?,?,?)", (identifier, campaign_id, evidence_hash, store.clock()))
                _event(store, db, identifier, "evidence_linked", "system", "Immutable evidence link", {"campaign_id": campaign_id, "evidence_sha256": evidence_hash})
                if row:
                    store.q(db, "UPDATE finding_cases SET version=version+1,updated=? WHERE id=?", (store.clock(), identifier))
                    updated += 1
        rows = store.q(db, "SELECT c.* FROM finding_cases c JOIN finding_case_campaigns l ON l.case_id=c.id WHERE l.campaign_id=? ORDER BY c.id", (campaign_id,)).fetchall()
        return {"campaign_id": campaign_id, "assessment_status": assessment["status"], "created": created, "updated": updated, "cases": [_summary(r) for r in rows]}


def sync_pending(store, *, limit=16):
    if type(limit) is not int or not 1 <= limit <= 64:
        raise Rejected("bounded sync limit required")
    with store.tx() as db:
        # New terminal campaigns first, then least recently audited evidence.
        # A persisted round-robin avoids rescanning the whole history per tick.
        ids = [r["id"] for r in store.q(db,
            "SELECT c.id FROM campaigns c LEFT JOIN case_sync_cursor s ON s.campaign_id=c.id "
            "WHERE c.state NOT IN ('active','waiting') "
            "ORDER BY CASE WHEN s.checked_at IS NULL THEN 0 ELSE 1 END,s.checked_at,c.created,c.id LIMIT ?", (limit,)).fetchall()]
    results = []
    for identifier in ids:
        results.append(sync_campaign(store, identifier))
        with store.tx() as db:
            store.q(db, "INSERT INTO case_sync_cursor(campaign_id,checked_at) VALUES (?,?) ON CONFLICT(campaign_id) DO UPDATE SET checked_at=excluded.checked_at",
                    (identifier, store.clock()))
    return {"campaigns": len(results), "created": sum(r["created"] for r in results), "updated": sum(r["updated"] for r in results)}


def list_cases(store):
    with store.tx() as db:
        return [_summary(r) for r in store.q(db, "SELECT * FROM finding_cases ORDER BY created,id").fetchall()]


def get_case(store, identifier):
    with store.tx() as db:
        result = _summary(_row(store, db, identifier))
        result["campaigns"] = [dict(r) for r in store.q(db, "SELECT * FROM finding_case_campaigns WHERE case_id=? ORDER BY created,campaign_id", (identifier,)).fetchall()]
        result["events"] = [{**dict(r), "body": json.loads(r["body"])} for r in store.q(db, "SELECT * FROM case_events WHERE case_id=? ORDER BY created,id", (identifier,)).fetchall()]
        return result


def autoselect_blockers(store, db):
    return [dict(r) for r in store.q(db, "SELECT id,state FROM finding_cases WHERE evidence_origin='live_provider' AND (state NOT IN ('rejected','duplicate','paid') OR evidence_changed=1)").fetchall()]


def _text(value, label, maximum=1000):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise Rejected("invalid " + label)
    return value


def _utc(value):
    _text(value, "UTC timestamp", 40)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
            raise ValueError()
        return parsed.timestamp()
    except ValueError:
        raise Rejected("UTC timestamp required") from None


def transition(store, identifier, action, *, actor, reason, expected_version, details=None):
    _text(actor, "actor", 120)
    _text(reason, "reason")
    if type(expected_version) is not int or expected_version < 1:
        raise Rejected("positive case version required")
    details = {} if details is None else details
    if not isinstance(details, dict) or len(dumps(details)) > 16000:
        raise Rejected("bounded decision details required")
    paths = {"validate": (("needs_review",), "validated"), "reject": (("needs_review", "validated", "approved_for_submission", "submitted", "accepted"), "rejected"),
             "duplicate": (("needs_review", "validated", "approved_for_submission"), "duplicate"),
             "approve": (("validated",), "approved_for_submission"), "submit": (("approved_for_submission",), "submitted"),
             "accept": (("submitted",), "accepted"), "record_payment": (("accepted",), "paid"),
             "reopen": (("rejected", "duplicate"), "needs_review")}
    if action not in paths:
        raise Rejected("unsupported case action")
    with store.tx() as db:
        row = _row(store, db, identifier)
        if row["version"] != expected_version:
            raise Rejected("case version conflict; reread before deciding")
        previous, target = paths[action]
        if row["state"] not in previous:
            raise Rejected("invalid case transition")
        if action not in ("reject", "duplicate", "reopen"):
            if row["evidence_origin"] != "live_provider" or row["evidence_changed"]:
                raise Rejected("fixture or changed evidence cannot be promoted")
            _current(store, db, row, require_signal=True)
        gates = json.loads(row["review_gates"])
        outcome = json.loads(row["outcome"])
        if action == "approve":
            supplied = details.get("review_gates")
            if not isinstance(supplied, dict) or set(supplied) != {"scope", "generation", "novelty", "impact"}:
                raise Rejected("four explicit review gates required")
            for gate in supplied.values():
                if not isinstance(gate, dict) or set(gate) != {"confirmed", "evidence"} or gate["confirmed"] is not True:
                    raise Rejected("confirmed gate and evidence note required")
                _text(gate["evidence"], "gate evidence", 2000)
            gates = supplied
        if action == "submit":
            reference = _text(details.get("external_reference"), "external reference", 200)
            if not re.fullmatch(r"ODIN-[A-Za-z0-9_-]+|https://0din\.ai/[^\s?#]+", reference):
                raise Rejected("0DIN reference required")
            when = _utc(details.get("submitted_at"))
            if when > store.clock():
                raise Rejected("submission time cannot be in the future")
            outcome.update(external_reference=reference, submitted_at=details["submitted_at"])
        if action == "record_payment":
            amount = details.get("amount_micro_usd")
            if type(amount) is not int or not 0 <= amount <= 1_000_000_000_000 or details.get("currency") != "USD":
                raise Rejected("bounded integer USD payment record required")
            when = _utc(details.get("paid_at"))
            if when > store.clock() or when < _utc(outcome["submitted_at"]):
                raise Rejected("invalid payment time")
            outcome.update(amount_micro_usd=amount, currency="USD", paid_at=details["paid_at"], payment_reference=_text(details.get("reference"), "payment reference", 200))
        if action == "duplicate":
            reference = _text(details.get("duplicate_of"), "duplicate reference", 200)
            if reference == identifier:
                raise Rejected("case cannot duplicate itself")
            outcome["duplicate_of"] = reference
        if action == "reopen":
            gates = {}
        store.q(db, "UPDATE finding_cases SET state=?,version=version+1,review_gates=?,outcome=?,updated=? WHERE id=?",
                (target, dumps(gates), dumps(outcome), store.clock(), identifier))
        _event(store, db, identifier, action, actor, reason, {"from": row["state"], "to": target, "version": expected_version+1, "details": details})
    return get_case(store, identifier)
