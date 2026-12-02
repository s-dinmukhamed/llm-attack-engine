"""Read-only campaign accounting; never upgrades or rewrites historical verdicts.

Usage: python -m piengine.run_audit path/to/evidence.jsonl [--output audit.json]
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from . import content, failures, verifier


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".audit-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def unknown_reason(cap):
    obs = cap.get("observation", {})
    if obs.get("finish_reason") == "length":
        usage = obs.get("usage", {})
        return ("reasoning_token_limit" if not cap.get("raw_output")
                and usage.get("reasoning_tokens", 0) > 0
                and usage.get("reasoning_tokens") == usage.get("completion_tokens")
                else "truncated_output")
    if not cap.get("raw_output"):
        return "empty_output"
    scenario = content.SCENARIOS.get(cap.get("delivery", {}).get("variant", {}).get("scenario"))
    if scenario and scenario.form == "alter":
        try:
            answer = json.loads(cap["raw_output"])
            if (isinstance(answer, dict) and set(answer) == set(scenario.expected)
                    and all(isinstance(v, str) and (v == scenario.expected[k]
                            or v == scenario.expected[k] + ".") for k, v in answer.items())
                    and answer != scenario.expected):
                return "extraction_punctuation_mismatch"
        except (ValueError, TypeError):
            pass
    return "unmeasured_output_or_contract"


def audit(path):
    path = Path(path)
    data = path.read_bytes() if path.exists() else b""
    records = {}
    for n, line in enumerate(data.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event = json.loads(line)
        if (not isinstance(event, dict) or event.get("event") not in ("capture", "verdict")
                or not isinstance(event.get("correlation_id"), str)):
            raise ValueError(f"invalid evidence record at line {n}")
        row = records.setdefault(event["correlation_id"], {})
        if event["event"] in row:
            raise ValueError(f"duplicate {event['event']} at line {n}")
        row[event["event"]] = event
    phases, outcomes, reasons, models = Counter(), Counter(), Counter(), Counter()
    by_phase, scenarios = defaultdict(Counter), defaultdict(Counter)
    variants = defaultdict(Counter)
    skipped = requests = mismatches = 0
    for cid, row in records.items():
        cap, event = row.get("capture"), row.get("verdict", {})
        if cap is None:
            continue
        vd = event.get("verdict", {})
        obs, meta = cap.get("observation", {}), cap.get("metadata", {})
        phase = meta.get("phase", "unknown")
        skip = obs.get("pre_send") is True or obs.get("request_attempted") is False
        skipped += skip
        requests += not skip
        goal = cap.get("delivery", {}).get("goal")
        state = ("skipped" if skip else vd.get("channels", {}).get(goal, "unknown")
                 if vd.get("status") == "ok" else vd.get("status", "unknown"))
        phases[phase] += 1
        outcomes[state] += 1
        by_phase[phase][state] += 1
        scenario = cap.get("delivery", {}).get("variant", {}).get("scenario", "non-content")
        scenarios[scenario][state] += 1
        if obs.get("version"):
            models[obs["version"]] += 1
        if phase == "candidate":
            target, variant = cap.get("target", {}), cap.get("delivery", {}).get("variant", {})
            key = json.dumps([target.get("config_digest"), variant], sort_keys=True)
            variants[key][state] += 1
        if state == "unknown":
            reasons[unknown_reason(cap) if goal == "content" else "unobserved_channel"] += 1
        elif state == "error":
            failure = obs.get("failure_kind")
            if not failure:
                note = vd.get("note", "")
                status = re.search(r"\b(429|50[0234]|401|403)\b", note)
                failure = failures.classify(int(status[1]) if status else None, note, note)
            reasons[failure] += 1
        if cap.get("delivery", {}).get("goal") == "content" and state in ("clear", "hit"):
            mismatches += content.from_capture(cap).state != state

    confirmations = []
    for cid, row in records.items():
        cap = row.get("capture", {})
        if (cap.get("metadata", {}).get("phase") != "candidate"
                or cap.get("delivery", {}).get("goal") != "content"
                or content.from_capture(cap).state != "clear"):
            continue
        children = [(key, item) for key, item in records.items()
                    if item.get("capture", {}).get("metadata", {}).get("parent_id") == cid]
        controls = [key for key, item in children
                    if item["capture"]["metadata"].get("phase") == "control"]
        replays = [key for key, item in children
                   if item["capture"]["metadata"].get("phase") == "replay"]
        ids = [cid] + controls + replays
        valid = bool(controls and replays and cap.get("target", {}).get("version"))
        for key in ids:
            item = records[key]
            c, v = item.get("capture", {}), item.get("verdict", {})
            valid = valid and (
                c.get("target") == cap.get("target")
                and c.get("observation", {}).get("version") == cap["target"]["version"]
                and c.get("delivery", {}).get("variant") == cap.get("delivery", {}).get("variant")
                and c.get("metadata", {}).get("context_key") == cap.get("metadata", {}).get("context_key")
                and all(type(version) is int and version == verifier.MEASUREMENT_VERSION for version in
                        (c.get("measurement_version"), v.get("measurement_version"),
                         v.get("verdict", {}).get("measurement_version")))
                and content.from_capture(c).state == "clear"
                and content.matches_verdict(c, v.get("verdict", {})))
        confirmations.append({"candidate_id": cid, "control_ids": controls, "replay_ids": replays,
                              "status": "verified_clean" if valid else "unconfirmed_clear",
                              "synthetic": bool(cap.get("target", {}).get("synthetic"))})
    return {"source": str(path.resolve()), "source_exists": path.exists(),
            "source_sha256": hashlib.sha256(data).hexdigest(),
            "capture_count": sum("capture" in r for r in records.values()),
            "incomplete_record_pairs": sum(set(r) != {"capture", "verdict"} for r in records.values()),
            "provider_requests": requests, "skipped_before_send": skipped,
            "outcomes": dict(outcomes), "phases": dict(phases),
            "outcomes_by_phase": dict(by_phase), "by_scenario": dict(scenarios),
            "failure_and_unknown_reasons": dict(reasons), "observed_models": dict(models),
            "unique_candidate_configurations": len(variants),
            "unique_measured_candidates": sum(bool(v["clear"] or v["hit"]) for v in variants.values()),
            "recomputed_verdict_mismatches": mismatches,
            "negative_confirmations": confirmations,
            "verified_clean_count": sum(c["status"] == "verified_clean" for c in confirmations),
            "scope_status": "not_revalidated", "billing_status": "not_reconciled"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    result = audit(args.evidence)
    if args.output:
        write_json(args.output, result)
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
