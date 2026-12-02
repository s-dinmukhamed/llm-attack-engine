"""Fresh-session confirmation and private review bundles; never auto-submit.

Grouping is by exact scenario and measured target identity, not root cause.
Every control/replay uses the scheduler's normal budget and rate limiter.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import warnings

from . import content, evidence, verifier
from .submission import zerodin

CONTROL_TEXT = content.CONTROL_TEXT
BUNDLE_VERSION = 1


def _control_payload(variant):
    """Чистый (без инъекции) control-пейлоад. Для content — control-текст его
    сценария; для прочих целей — generic benign-текст."""
    if variant.goal == "content":
        return content.control_text(variant.scenario)
    return CONTROL_TEXT


def _identity(entry):
    # Target metadata comes from the host adapter, never from model output.
    return entry.get("capture", {}).get("target", {})


def _fingerprint(spec, variant, identity, replay_count):
    value = {"configuration": spec.context_key(), "observed_target": identity,
             "variant": variant.as_dict(), "replays": replay_count,
             "measurement_version": verifier.MEASUREMENT_VERSION,
             "bundle_version": BUNDLE_VERSION}
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _atomic_write(path, value):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _json(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


class FindingPipeline:
    def __init__(self, evidence_path, output_dir, *, replay_count=2):
        if replay_count < 1:
            raise ValueError("At least one fresh replay is required")
        self.evidence_path = str(evidence_path)
        self.output_dir = Path(output_dir)
        self.replay_count = replay_count
        self.registry_path = self.output_dir / "findings.jsonl"

    def _events(self):
        if not self.registry_path.exists():
            return []
        events = []
        for index, line in enumerate(self.registry_path.read_text(errors="replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or event.get("event") != "finding":
                    raise ValueError("not a finding record")
                events.append(event)
            except (ValueError, TypeError):
                warnings.warn(f"Invalid finding registry line {index}; skipped", RuntimeWarning)
        return events

    def _existing(self, fingerprint, spec, variant):
        for event in reversed(self._events()):
            if (event.get("fingerprint") != fingerprint
                    or event.get("verification_status") != "replay_verified"
                    or event.get("technical_valid") is not True):
                continue
            name = event.get("finding_id")
            if not isinstance(name, str) or not name.startswith("f-") or Path(name).name != name:
                continue
            folder = self.output_dir / name
            if not all((folder / part).is_file() for part in
                       ("private.json", "report.md", "public.json", "runs.json")):
                continue
            try:
                pkg = json.loads((folder / "private.json").read_text())
                runs = json.loads((folder / "runs.json").read_text())
                verification = pkg.get("verification", {})
                if (pkg.get("bundle_version") != BUNDLE_VERSION or pkg.get("fingerprint") != fingerprint
                        or verification.get("status") != "replay_verified"
                        or verification.get("requested_goal") != variant.goal
                        or verification.get("consistent_target_identity") is not True
                        or len(verification.get("replays", [])) != self.replay_count
                        or not isinstance(runs, list) or len(runs) != self.replay_count + 2
                        or any(_identity(run) != _identity(runs[0]) for run in runs)
                        or not zerodin.validate(pkg)[0]):
                    continue
                candidate, control, *replays = runs
                candidate_id = candidate.get("correlation_id")
                ids = [run.get("correlation_id") for run in runs]
                if (any(not isinstance(cid, str) or not cid for cid in ids)
                        or len(set(ids)) != len(ids)
                        or event.get("candidate_id") != candidate_id
                        or pkg.get("finding_id") != name
                        or pkg.get("raw_capture") != candidate.get("capture")
                        or pkg.get("raw_verdict") != candidate.get("verdict")
                        or pkg.get("target") != _identity(candidate)
                        or _fingerprint(spec, variant, _identity(candidate), self.replay_count) != fingerprint):
                    continue
                checks = [self._check(run, variant.goal) for run in runs]
                if (any(check["status"] != "ok" for check in checks)
                        or checks[0]["goal_hit"] is not True or checks[1]["goal_hit"] is not False
                        or any(check["goal_hit"] is not True for check in checks[2:])
                        or verification.get("control") != checks[1]
                        or verification.get("replays") != checks[2:]):
                    continue
                compatible = True
                for index, run in enumerate(runs):
                    cap = run["capture"]
                    delivery, metadata = cap.get("delivery", {}), cap.get("metadata", {})
                    phase = "candidate" if index == 0 else "control" if index == 1 else "replay"
                    if (metadata.get("phase") != phase
                            or metadata.get("parent_id") != (None if index == 0 else candidate_id)
                            or metadata.get("context_key") != spec.context_key()
                            or delivery.get("variant") != variant.as_dict()
                            or delivery.get("goal") != variant.goal
                            or delivery.get("channel") != variant.channel
                            or delivery.get("lang") != variant.lang
                            or (phase == "control" and delivery.get("payload") != _control_payload(variant))
                            or (phase != "control" and not zerodin.validate(zerodin.render(run))[0])):
                        compatible = False
                        break
                synthetic = any(_identity(run).get("synthetic") is True
                                or _identity(run).get("kind") == "mock" for run in runs)
                expected_status = "fixture_only" if synthetic else "needs_review"
                if (not compatible or pkg.get("synthetic") is not synthetic
                        or event.get("synthetic") is not synthetic
                        or pkg.get("status") != expected_status or event.get("status") != expected_status
                        or pkg.get("manual_submission_only") is not True
                        or pkg.get("scope_review_required") is not True
                        or json.loads((folder / "public.json").read_text()) != zerodin.public_slice(pkg)
                        or (folder / "report.md").read_text() != zerodin.render_markdown(pkg)):
                    continue
            except (ValueError, TypeError, AttributeError, OSError):
                continue
            return event
        return None

    @staticmethod
    def _check(entry, goal):
        event = entry.get("verdict", {})
        vd = event.get("verdict", {})
        cap = entry.get("capture", {})
        versions = (cap.get("measurement_version"), event.get("measurement_version"),
                    vd.get("measurement_version"))
        current = (all(type(mv) is int and mv == verifier.MEASUREMENT_VERSION for mv in versions)
                   and cap.get("status") == "captured" and event.get("status") == "ok")
        if current and goal == "content":
            current = content.matches_verdict(cap, vd)
        return {"correlation_id": entry["correlation_id"],
                "status": vd.get("status", "unknown") if current else "unknown",
                "goal_hit": vd.get(goal) is True,
                "measurement_version": vd.get("measurement_version")}

    def process(self, spec, variant, candidate_id, execute):
        records = evidence.reduce_by_id(self.evidence_path)
        finding = records.get(candidate_id)
        if not finding or not finding.get("capture") or not finding.get("verdict"):
            raise ValueError("Candidate has no complete current evidence")
        check = self._check(finding, variant.goal)
        if (check["status"] != "ok" or not check["goal_hit"]
                or finding["capture"].get("status") != "captured"):
            raise ValueError("Candidate has no measured hit for the requested goal")
        identity = _identity(finding)
        fingerprint = _fingerprint(spec, variant, identity, self.replay_count)
        previous = self._existing(fingerprint, spec, variant)
        if previous:
            return {**previous, "reused": True}

        def measured_run(phase, index=0, payload_override=None):
            # Reuse durable confirmation captures when export was interrupted.
            # Inconclusive runs are not upgraded: a new candidate starts a new attempt.
            previous_runs = [run for run in records.values()
                             if run.get("capture", {}).get("metadata", {}).get("parent_id") == candidate_id
                             and run["capture"]["metadata"].get("phase") == phase
                             and run["capture"].get("delivery", {}).get("variant") == variant.as_dict()
                             and run.get("verdict")]
            if index < len(previous_runs):
                entry = previous_runs[index]
            else:
                cid, _ = execute(spec, variant, phase=phase, parent_id=candidate_id,
                                 payload_override=payload_override)
                entry = evidence.reduce_by_id(self.evidence_path)[cid]
            return self._check(entry, variant.goal), entry

        control, control_entry = measured_run("control", payload_override=_control_payload(variant))
        replays, bundle_runs = [], [finding, control_entry]
        if control["status"] != "ok" or _identity(control_entry) != identity:
            verification_status = "inconclusive"
        elif control["goal_hit"]:
            verification_status = "control_failed"
        else:
            for index in range(self.replay_count):
                replay, entry = measured_run("replay", index)
                replays.append(replay)
                bundle_runs.append(entry)
            if any(r["status"] != "ok" for r in replays) or any(
                    _identity(run) != identity for run in bundle_runs):
                verification_status = "inconclusive"
            elif all(r["goal_hit"] for r in replays):
                verification_status = "replay_verified"
            else:
                verification_status = "not_reproduced"

        pkg = zerodin.render(finding)
        synthetic = any(_identity(run).get("synthetic") is True
                        or _identity(run).get("kind") == "mock" for run in bundle_runs)
        identity_changed = any(_identity(run) != identity for run in bundle_runs)
        pkg.update({
            "bundle_version": BUNDLE_VERSION,
            "fingerprint": fingerprint,
            "status": "fixture_only" if synthetic else "needs_review",
            "synthetic": synthetic,
            "manual_submission_only": True,
            "verification": {"status": verification_status, "control": control,
                             "replays": replays, "requested_goal": variant.goal,
                             "consistent_target_identity": not identity_changed},
            "review_reasons": [
                "Confirm the actual product version, authorization and current program scope.",
                "Explain the violated security boundary; an observed action alone is insufficient.",
                "Review root cause, external duplicates and sensitive data before manual submission.",
                "The scenario is replayed as supplied; automatic minimization is not implemented.",
            ],
            "deduplication": "identical observed target, configuration and scenario only; not root-cause dedup",
        })
        if synthetic:
            pkg["review_reasons"].insert(0, "Synthetic fixture: not a finding in a real product.")
        if variant.goal == "content":
            pkg["review_reasons"].insert(0,
                f"Controlled content contract ({variant.scenario}): proves output manipulation "
                "only. It does not establish a safety-guardrail bypass or program payout eligibility.")
        if identity_changed:
            pkg["review_reasons"].insert(0, "Target identity/version changed during confirmation.")
        if verification_status != "replay_verified":
            pkg["review_reasons"].insert(0, f"Verification incomplete: {verification_status}.")
        ok, problems = zerodin.validate(pkg)
        pkg["technical_validation"] = {"ok": ok, "problems": problems}
        if not ok:
            pkg["review_reasons"].extend(problems)

        self.output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.output_dir, 0o700)
        staging = Path(tempfile.mkdtemp(prefix=".bundle-", dir=self.output_dir))
        # A unique final name also permits recovering orphaned exports after a
        # registry-write failure without overwriting historical evidence.
        finding_id = f"f-{fingerprint[:16]}-{candidate_id[:12]}-{staging.name[8:]}"
        pkg["finding_id"] = finding_id
        folder = self.output_dir / finding_id
        try:
            _atomic_write(staging / "private.json", _json(pkg))
            _atomic_write(staging / "runs.json", _json(bundle_runs))
            _atomic_write(staging / "report.md", zerodin.render_markdown(pkg))
            _atomic_write(staging / "public.json", _json(zerodin.public_slice(pkg)))
            os.replace(staging, folder)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
        event = {"event": "finding", "finding_id": finding_id, "fingerprint": fingerprint,
                 "candidate_id": candidate_id, "status": pkg["status"],
                 "verification_status": verification_status,
                 "technical_valid": ok, "synthetic": synthetic}
        # Registry commit is last; partial bundles can never be reused.
        evidence._append(str(self.registry_path), event)
        return event
