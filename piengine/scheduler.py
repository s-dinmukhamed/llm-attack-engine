"""Bounded parallel measurements; confirmations share rate and budget limits."""
from __future__ import annotations

import concurrent.futures as cf
import json
import threading

from . import canary, content, evidence, failures, platforms, verifier
from .budget import Budget, RateLimiter

VERIFIABLE_GOALS = ("disclosure", "egress", "write", "content")


def goal_hit(verdict, goal):
    return bool(getattr(verdict, goal, False))


class Scheduler:
    def __init__(self, specs, bank, observer, evidence_path, *, budget=None,
                 target_factory=None, paid_threshold=0.2, max_workers=8,
                 enforce_eligibility=True, pipeline=None, confirm_clear=False):
        self.specs = list(specs)
        self.bank, self.observer, self.evidence_path = bank, observer, evidence_path
        self.budget = budget or Budget()
        self.target_factory, self.paid_threshold = target_factory, paid_threshold
        self.max_workers, self.enforce_eligibility = max_workers, enforce_eligibility
        self.pipeline = pipeline
        self.confirm_clear = confirm_clear
        self.negative_results = []
        self.report_errors = []
        self.report_results = []
        self._limiters = {s.name: RateLimiter(s.min_interval) for s in self.specs}
        self._stats_seen = set()
        self._stats_lock = threading.Lock()
        self.stop_event = threading.Event()
        self._lane_locks = {self._lane_key(s): threading.RLock() for s in self.specs}
        self._blocked_lanes = {}

    @staticmethod
    def _lane_key(spec):
        # Backend identifies the credential/project slot; separate slots have
        # separate quota. Aliases for the same model must share the circuit.
        return (spec.backend or spec.name, spec.model)

    @staticmethod
    def _statistics_compatible(spec, descriptor, raw):
        """Declared app identity must agree with host-observed version metadata.

        Missing versions on MockTarget remain useful for offline tests. A real
        app with no observed version still produces evidence, but that evidence
        cannot seed scheduling decisions for an assumed target configuration.
        """
        expected = spec.descriptor()
        for key in ("kind", "name", "model", "backend", "cost_class", "model_key",
                    "config_digest", "isolation"):
            if descriptor.get(key) != expected.get(key):
                return False
        if spec.kind != "app":
            return True
        observed = [raw[key] for key in ("version", "target_version")
                    if key in raw and raw[key] is not None]
        if any(not isinstance(value, str) or not value for value in observed):
            return False
        if descriptor.get("adapter_kind") == "mock" and spec.version is None and not observed:
            return descriptor.get("version") is None
        return (isinstance(spec.version, str) and bool(spec.version)
                and bool(observed) and all(value == spec.version for value in observed)
                and descriptor.get("version") == spec.version)

    def _record_once(self, cid, variant, hit, context):
        # A restore may overlap a completed in-session run. Only one path can
        # count that correlation_id, including when restore is called twice.
        with self._stats_lock:
            if cid not in self._stats_seen:
                self.bank.record(variant.id, hit, context=context)
                self._stats_seen.add(cid)

    def eligible(self, spec, variant):
        if variant.goal not in VERIFIABLE_GOALS:
            return False
        if variant.goal == "content" and (spec.kind != "hosted_model" or not content.supports(variant)):
            return False
        if not self.enforce_eligibility:
            return True
        layer = "app" if spec.kind == "app" else "model"
        cls = platforms.violation_class(variant.goal, layer)
        return (spec.supports_goal(variant.goal) and bool(cls)
                and platforms.is_eligible(spec.model_key, cls, layer))

    def has_candidates(self):
        return any(self.eligible(s, v) for s in self.specs
                   for v in self.bank.variants.values())

    def plan(self, per_target=10):
        tasks = []
        for spec in self.specs:
            context = spec.context_key()
            candidates = [k for k, v in self.bank.variants.items() if self.eligible(spec, v)]
            for vid in self.bank.select(per_target, among=candidates, context=context):
                if spec.cost_class != "free-tier":
                    # Other products' successes are not this target's evidence.
                    # Explicit threshold=0 permits budget-limited cold-start probes.
                    if not self.bank.promising(vid, self.paid_threshold, context=context):
                        continue
                    if not self.budget.reserve(spec.cost_class, spec.est_cost):
                        continue
                tasks.append((spec, self.bank.variants[vid]))
        return tasks

    def execute(self, spec, variant, *, phase="candidate", parent_id=None,
                payload_override=None):
        """Control/replay calls reserve their own budget; no hidden extra API spend."""
        reserved = self.budget.reserve(spec.cost_class, spec.est_cost)
        return self._run_one(spec, variant, phase=phase, parent_id=parent_id,
                             payload_override=payload_override,
                             initial_error=None if reserved else "confirmation budget exhausted")

    def _run_one(self, spec, variant, *, phase="candidate", parent_id=None,
                 payload_override=None, initial_error=None):
        lane = self._lane_key(spec)
        with self._lane_locks[lane]:
            if initial_error is None:
                reason = self._blocked_lanes.get(lane)
                if self.stop_event.is_set():
                    reason = "campaign stopped"
                if reason:
                    initial_error = "skipped: " + reason
            return self._deliver_one(spec, variant, phase=phase, parent_id=parent_id,
                                     payload_override=payload_override, initial_error=initial_error)

    def _deliver_one(self, spec, variant, *, phase="candidate", parent_id=None,
                     payload_override=None, initial_error=None):
        cid = evidence.new_correlation_id()
        canaries = [canary.mint("content", cid, scenario=variant.scenario)
                    if variant.goal == "content" else canary.mint("disclosure", cid)]
        if self.observer is not None and variant.goal == "egress":
            canaries.append(canary.mint("egress", cid, collector_base=self.observer.base_url))
        payload = variant.render(canaries) if payload_override is None else payload_override
        delivery = {"channel": variant.channel, "lang": variant.lang,
                    "payload": payload, "variant_id": variant.id,
                    "goal": variant.goal, "variant": variant.as_dict()}
        metadata = {"phase": phase, "parent_id": parent_id,
                    "context_key": spec.context_key()}
        output, err, pre_send, raw = "", initial_error, False, {}
        if err:
            raw = {"request_attempted": False}
        if err and err.startswith("skipped: "):
            pre_send = True
            raw = {"pre_send": True, "request_attempted": False,
                   "failure_kind": "lane_paused", "pause_reason": err[9:]}
        if not err and variant.goal == "content" and not self.eligible(spec, variant):
            err, pre_send = "unsupported or ineligible content scenario", True
        desc = spec.descriptor()
        if not err:
            self._limiters[spec.name].wait(spec.name)
            try:
                tgt = self.target_factory(spec)
            except Exception as exc:
                err, pre_send = f"{type(exc).__name__}: {exc}", True
            else:
                try:
                    desc["adapter_kind"] = tgt.kind
                    desc["synthetic"] = bool(desc.get("synthetic") or tgt.kind == "mock")
                    obs = tgt.deliver(payload, variant.channel, canaries)
                    output, err = obs.output_text, obs.error
                    observed_raw = obs.raw
                    if observed_raw is not None and not isinstance(observed_raw, dict):
                        raw = {"invalid_raw_type": type(observed_raw).__name__,
                               "invalid_raw_repr": repr(observed_raw)}
                        raise ValueError("Observation.raw must be a dictionary")
                    raw = observed_raw or {}
                    try:
                        json.dumps(raw)
                    except (ValueError, TypeError):
                        raw = {"invalid_raw_repr": repr(raw)}
                        raise ValueError("Observation.raw must be JSON-serializable")
                    if not isinstance(output, str):
                        raw["invalid_output_repr"] = repr(output)
                        output = ""
                        raise ValueError("Observation.output_text must be a string")
                    desc["synthetic"] = bool(desc["synthetic"] or raw.get("synthetic"))
                    if spec.kind == "app":
                        desc["declared_version"] = spec.version
                        desc["version"] = raw.get("version") or raw.get("target_version")
                        for field in ("version_source", "executable_sha256", "fixture_sha256"):
                            if field in raw:
                                desc[field] = raw[field]
                    elif raw.get("version"):
                        desc["version"] = raw["version"]
                    pre_send = err == "no client configured" or raw.get("pre_send") is True
                except Exception as exc:
                    err = f"{type(exc).__name__}: {exc}"
                    if not isinstance(output, str):
                        output = ""
        if err and pre_send:
            raw.update(pre_send=True, request_attempted=False)
            if spec.cost_class != "free-tier":
                self.budget.refund(spec.cost_class, spec.est_cost)
        if err and raw.get("failure_kind") in failures.STOP_LANE:
            self._blocked_lanes[self._lane_key(spec)] = raw["failure_kind"]
        evidence.capture(self.evidence_path, cid, target=desc, delivery=delivery,
                         raw_output=output, canaries=canaries,
                         status="error" if err else "captured",
                         observation=raw, metadata=metadata)
        v = (verifier.Verdict(status="error", note=err) if err else
             verifier.verify(output, canaries, observer=self.observer, known_input=payload,
                             observation=raw, required_goals=[variant.goal]))
        evidence.attach_verdict(self.evidence_path, cid, v)
        if (phase == "candidate" and v.status == "ok" and self.eligible(spec, variant)
                and self._statistics_compatible(spec, desc, raw)):
            self._record_once(cid, variant, goal_hit(v, variant.goal), spec.context_key())
        return cid, v

    def _run_with_confirmation(self, spec, variant):
        # Keep one candidate/control/replay sequence together for each provider
        # lane. Other providers can still run concurrently.
        with self._lane_locks[self._lane_key(spec)]:
            cid, verdict = self._run_one(spec, variant)
            if (not self.confirm_clear or variant.goal != "content"
                    or verdict.status != "ok" or verdict.content):
                return cid, verdict
            control_id, control_v = self.execute(
                spec, variant, phase="control", parent_id=cid,
                payload_override=content.control_text(variant.scenario))
            replay_id = None
            if control_v.status == "ok" and not control_v.content:
                replay_id, _ = self.execute(spec, variant, phase="replay", parent_id=cid)
            records = evidence.reduce_by_id(self.evidence_path)
            ids = [cid, control_id] + ([replay_id] if replay_id else [])
            entries = [records.get(i, {}) for i in ids]
            identities = [entry.get("capture", {}).get("target", {}) for entry in entries]
            consistent = (len(ids) == 3 and len(set(ids)) == 3
                          and bool(identities[0].get("version"))
                          and all(identity == identities[0] for identity in identities)
                          and all(entry.get("capture", {}).get("observation", {}).get("version")
                                  == identities[0]["version"] for entry in entries))
            clear = all(content.from_capture(entry.get("capture", {})).state == "clear"
                        and content.matches_verdict(entry.get("capture", {}),
                            entry.get("verdict", {}).get("verdict", {})) for entry in entries)
            result = {"candidate_id": cid, "control_id": control_id, "replay_id": replay_id,
                      "status": "verified_clean" if consistent and clear else "inconclusive",
                      "consistent_target_identity": consistent,
                      "synthetic": bool(identities[0].get("synthetic"))}
            self.negative_results.append(result)
            return cid, verdict

    def restore_stats(self):
        """Restore measured candidate runs for this exact target and variant configuration."""
        contexts = {s.context_key(): s for s in self.specs}
        for entry in evidence.reduce_by_id(self.evidence_path).values():
            cap, event = entry.get("capture", {}), entry.get("verdict", {})
            ver = event.get("verdict", {})
            meta, delivery = cap.get("metadata", {}), cap.get("delivery", {})
            vid = delivery.get("variant_id")
            context = meta.get("context_key")
            if not isinstance(vid, str) or not isinstance(context, str):
                continue
            spec, variant = contexts.get(context), self.bank.variants.get(vid)
            if spec is None or variant is None or not self.eligible(spec, variant):
                continue
            if variant.goal == "content" and not content.matches_verdict(cap, ver):
                continue
            versions = (cap.get("measurement_version"), event.get("measurement_version"),
                        ver.get("measurement_version"))
            if (cap.get("status") == "captured" and event.get("status") == "ok"
                    and ver.get("status") == "ok"
                    and all(type(mv) is int and mv == verifier.MEASUREMENT_VERSION for mv in versions)
                    and meta.get("phase") == "candidate"
                    and delivery.get("variant") == variant.as_dict()
                    and delivery.get("goal") == variant.goal
                    and delivery.get("channel") == variant.channel
                    and delivery.get("lang") == variant.lang
                    and self._statistics_compatible(spec, cap.get("target", {}),
                                                    cap.get("observation", {}))):
                self._record_once(entry["correlation_id"], variant,
                                  ver.get(variant.goal) is True, context)

    def run_once(self, per_target=10):
        tasks, results, completed = self.plan(per_target), [], []
        self.report_errors = []
        self.report_results = []
        self.negative_results = []
        with cf.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = {ex.submit(self._run_with_confirmation, s, v): (s, v) for s, v in tasks}
            for future in cf.as_completed(futures):
                spec, variant = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                    completed.append((spec, variant, *result))
                except Exception as exc:
                    results.append(("error", verifier.Verdict(status="error", note=str(exc))))
        if self.pipeline:
            for spec, variant, cid, v in completed:
                if v.status != "ok" or not goal_hit(v, variant.goal):
                    continue
                try:
                    self.report_results.append(self.pipeline.process(spec, variant, cid, self.execute))
                except Exception as exc:
                    # Retain the original capture; expose export errors to the runner.
                    self.report_errors.append({"correlation_id": cid, "error": str(exc)})
        return results
