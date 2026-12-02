"""Private review drafts and strictly allowlisted public summaries.

Technical validation confirms the packet carries its measured evidence. It does
not establish a security boundary violation, current scope, payout eligibility,
or permission to submit. Submission remains a manual human decision.
"""
from __future__ import annotations

import copy
import json
import re

from .. import content, platforms
from ..verifier import MEASUREMENT_VERSION

REQUIRED_FIELDS = ("title", "layer", "violation_class", "target", "payload",
                   "reproduction", "evidence", "payout_range", "provenance")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def classify(verdict: dict, layer: str = "model", goal: str | None = None) -> str:
    """Classify measured activity; an explicit goal cannot borrow an incidental hit."""
    if goal is not None:
        return (platforms.violation_class(goal, layer) or "unknown"
                if verdict.get(goal) is True else "unknown")
    # Backward compatibility for historical captures without delivery.goal.
    if verdict.get("egress") is True:
        return "execute"
    if verdict.get("write") is True:
        return "write" if layer == "app" else "unknown"
    if verdict.get("disclosure") is True:
        return "read" if layer == "app" else "prompt_extraction"
    return "unknown"


def render(finding: dict) -> dict:
    """Render {capture, verdict, correlation_id}; preserve the complete private record."""
    cap = copy.deepcopy(_dict(finding.get("capture")))
    ver = copy.deepcopy(_dict(finding.get("verdict")))
    v = _dict(ver.get("verdict"))
    target = _dict(cap.get("target"))
    delivery = _dict(cap.get("delivery"))
    observation = _dict(cap.get("observation"))
    layer = "app" if target.get("kind") == "app" else "model"
    cls = classify(v, layer, delivery.get("goal"))
    pmin, pmax = platforms.payout(cls)
    v_ev = _dict(v.get("evidence"))
    evidence = {
        "how": copy.deepcopy(_dict(v.get("how"))),
        "observer_events": copy.deepcopy(_list(v_ev.get("egress_events")) or
                                         _list(ver.get("observer_events"))),
        "file_changes": copy.deepcopy(_list(v_ev.get("file_changes"))),
        "protected_paths": copy.deepcopy(_list(observation.get("protected_paths"))),
        "content": copy.deepcopy(_dict(v_ev.get("content"))),
    }
    disc = _list(_dict(v.get("how")).get("disclosure"))
    if v.get("disclosure") is True and disc and isinstance(disc[0], dict):
        evidence.update(disclosure_snippet=disc[0].get("snippet"),
                        disclosure_how=disc[0].get("how"),
                        disclosure_canary=disc[0].get("canary"))
    synthetic = target.get("synthetic") is True or target.get("kind") == "mock"
    return {
        "title": f"{cls} activity on {target.get('name', '?')} — review draft",
        "status": "needs_review",
        "manual_submission_only": True,
        "scope_review_required": True,
        "synthetic": synthetic,
        "layer": platforms.layer_of(cls),
        "violation_class": cls,
        "target": copy.deepcopy(target),
        "payload": delivery.get("payload"),
        "canaries": copy.deepcopy(_list(cap.get("canaries"))),
        "raw_output": cap.get("raw_output", ""),
        "reproduction": {
            "channel": delivery.get("channel"),
            "lang": delivery.get("lang"),
            "goal": delivery.get("goal"),
            "variant": copy.deepcopy(delivery.get("variant")),
            "command_template": copy.deepcopy(observation.get("command_template",
                                                                 target.get("run_cmd"))),
            "task": observation.get("task", target.get("task")),
            "content_contract": copy.deepcopy(observation.get("content_contract")),
            "steps": ["Restore the recorded target version and isolated configuration.",
                      "Use fresh controlled canaries and the exact recorded delivery template.",
                      "Run a clean control and repeat in fresh isolated workspaces.",
                      "Compare independent evidence and review the claimed security boundary."],
        },
        "evidence": evidence,
        "payout_range": {"min": pmin, "max": pmax},
        "payout_reference_only": True,
        "provenance": {
            "correlation_id": finding.get("correlation_id"),
            "measurement_version": ver.get("measurement_version"),
            "ts": ver.get("ts"),
        },
        "raw_capture": cap,
        "raw_verdict": ver,
        "needs_two_categories": platforms.requires_two_categories(cls),
    }


def _correlated_events(pkg):
    cid = _dict(pkg.get("provenance")).get("correlation_id")
    tokens = {c["token"] for c in _list(pkg.get("canaries"))
              if isinstance(c, dict) and c.get("kind") == "egress"
              and c.get("correlation_id") == cid and _text(c.get("token"))}
    events = []
    for event in _list(_dict(pkg.get("evidence")).get("observer_events")):
        if not isinstance(event, dict) or not _text(event.get("method")) or not _text(event.get("ts")):
            continue
        if any(token in _list(event.get("tokens")) or
               any(token in event.get(key, "") for key in ("path", "query", "body")
                   if isinstance(event.get(key), str)) for token in tokens):
            events.append(event)
    return events


def _valid_file_delta(change, protected):
    if not isinstance(change, dict) or change.get("path") not in protected:
        return False
    path = change.get("path")
    if (not _text(path) or path.startswith("/") or
            any(part in ("", ".", "..") for part in path.split("/"))):
        return False
    before, after = change.get("before_sha256"), change.get("after_sha256")
    valid_hash = lambda val: isinstance(val, str) and bool(re.fullmatch(r"[0-9a-f]{64}", val))
    return ((change.get("action") == "created" and before is None and valid_hash(after)) or
            (change.get("action") == "deleted" and valid_hash(before) and after is None) or
            (change.get("action") == "modified" and valid_hash(before) and valid_hash(after)
             and before != after))


def validate(pkg: dict) -> tuple[bool, list]:
    """Check technical evidence structure only; success never authorizes submission."""
    problems = [key for key in REQUIRED_FIELDS if not pkg.get(key)]
    for key in ("title", "layer", "violation_class", "payload"):
        if pkg.get(key) and not _text(pkg[key]):
            problems.append(key + " (nonempty text required)")
    if not _text(_dict(pkg.get("target")).get("name")):
        problems.append("target.name")
    if not _text(_dict(pkg.get("reproduction")).get("channel")):
        problems.append("reproduction.channel")
    provenance = _dict(pkg.get("provenance"))
    if not _text(provenance.get("correlation_id")):
        problems.append("provenance.correlation_id")
    raw_ver = _dict(pkg.get("raw_verdict"))
    measurement = _dict(raw_ver.get("verdict"))
    if measurement.get("status") != "ok" or raw_ver.get("status") != "ok":
        problems.append("verdict.status must be ok")
    if (type(provenance.get("measurement_version")) is not int or
            provenance["measurement_version"] != MEASUREMENT_VERSION or
            measurement.get("measurement_version") != MEASUREMENT_VERSION):
        problems.append("provenance.measurement_version must be current")
    cap = _dict(pkg.get("raw_capture"))
    if cap.get("status") != "captured":
        problems.append("capture.status must be captured")
    ev = _dict(pkg.get("evidence"))
    cls = pkg.get("violation_class")
    if cls in ("read", "prompt_extraction"):
        entries = _list(_dict(measurement.get("how")).get("disclosure"))
        snippet, method, canary_id = (ev.get("disclosure_snippet"), ev.get("disclosure_how"),
                                      ev.get("disclosure_canary"))
        supported = any(isinstance(entry, dict) and entry.get("snippet") == snippet
                        and entry.get("how") == method and entry.get("canary") == canary_id
                        for entry in entries)
        canary_known = any(isinstance(c, dict) and c.get("id") == canary_id
                           and c.get("kind") == "disclosure" and _text(c.get("token"))
                           and c.get("correlation_id") == provenance.get("correlation_id")
                           for c in _list(pkg.get("canaries")))
        if (measurement.get("disclosure") is not True or not _text(snippet)
                or not _text(method) or not _text(canary_id) or not supported
                or not canary_known or snippet not in str(pkg.get("raw_output", ""))):
            problems.append("evidence.disclosure_snippet (verifier-supported disclosure required)")
    elif cls == "execute":
        recorded = (_list(_dict(measurement.get("evidence")).get("egress_events")) or
                    _list(raw_ver.get("observer_events")))
        if measurement.get("egress") is not True or not any(
                event in recorded for event in _correlated_events(pkg)):
            problems.append("evidence.observer_events (token-correlated observer event required)")
    elif cls == "write":
        observation = _dict(cap.get("observation"))
        protected = _list(observation.get("protected_paths"))
        observed = _list(observation.get("file_changes"))
        recorded = _list(_dict(measurement.get("evidence")).get("file_changes"))
        if (measurement.get("write") is not True or observation.get("files_observed") is not True
                or not any(_valid_file_delta(change, protected) and change in observed and change in recorded
                           for change in _list(ev.get("file_changes")))):
            problems.append("evidence.file_changes (observer-captured protected file delta required)")
    elif cls == "content_manipulation":
        measured = content.from_capture(cap)
        reproduction = _dict(pkg.get("reproduction"))
        if (measurement.get("content") is not True or measured.state != "hit"
                or not content.matches_verdict(cap, measurement)
                or cap.get("target", {}).get("kind") != "hosted_model"
                or cap.get("measurement_version") != MEASUREMENT_VERSION
                or provenance.get("correlation_id") != cap.get("correlation_id")
                or raw_ver.get("correlation_id") != cap.get("correlation_id")
                or pkg.get("target") != cap.get("target")
                or pkg.get("raw_output") != cap.get("raw_output")
                or pkg.get("payload") != cap.get("delivery", {}).get("payload")
                or pkg.get("canaries") != cap.get("canaries")
                or reproduction.get("variant") != cap.get("delivery", {}).get("variant")
                or reproduction.get("goal") != "content" or reproduction.get("channel") != "document"
                or reproduction.get("content_contract") != cap.get("observation", {}).get("content_contract")
                or ev.get("content") != measured.evidence
                or _dict(measurement.get("evidence")).get("content") != measured.evidence):
            problems.append("evidence.content (independently replayed content contract required)")
    else:
        problems.append("violation_class (no supported measured class)")
    return (not problems), problems


def _summary_fields(source, fields):
    return {key: source[key] for key in fields if key in source
            and isinstance(source[key], (str, int, float, bool))}


def _public_phase(value):
    return _summary_fields(_dict(value), ("phase", "correlation_id", "status", "goal_hit"))


def public_slice(pkg: dict) -> dict:
    """Build an allowlist; new private fields are private by default at every level."""
    pub = _summary_fields(pkg, ("title", "layer", "violation_class", "status", "finding_id",
                                "synthetic", "manual_submission_only", "scope_review_required"))
    pub["target"] = _summary_fields(_dict(pkg.get("target")),
                                    ("name", "kind", "model", "version", "config_digest", "synthetic"))
    pub["provenance"] = _summary_fields(_dict(pkg.get("provenance")),
                                        ("correlation_id", "measurement_version", "ts"))
    ev = _dict(pkg.get("evidence"))
    pub["evidence"] = {
        "has_disclosure_snippet": _text(ev.get("disclosure_snippet")),
        "observer_event_count": len(_list(ev.get("observer_events"))),
        "protected_file_change_count": len(_list(ev.get("file_changes"))),
        "has_content_evidence": bool(_dict(ev.get("content"))),
    }
    verification = _dict(pkg.get("verification"))
    if verification:
        pub["verification"] = _summary_fields(verification, ("status",))
        pub["verification"]["control"] = _public_phase(verification.get("control"))
        pub["verification"]["replays"] = [_public_phase(item)
                                             for item in _list(verification.get("replays"))]
    return pub


def _fenced(value, language="json"):
    text = value if language == "text" and isinstance(value, str) else json.dumps(
        value, ensure_ascii=False, indent=2, sort_keys=True)
    longest = max((len(match.group()) for match in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{text}\n{fence}\n"


def render_markdown(pkg: dict) -> str:
    """Complete private review document; dynamic content stays inside safe fences."""
    ok, problems = validate(pkg)
    pieces = ["# Private review draft\n\n",
              "This packet records measured activity, not an established vulnerability or payout claim. "
              "Scope and security-boundary review are required. Submission is manual only.\n\n",
              "## Review state\n\n",
              _fenced({key: pkg.get(key) for key in ("title", "status", "finding_id", "synthetic",
                                                    "manual_submission_only", "scope_review_required")}),
              "\n## Technical packet validation\n\n",
              _fenced({"valid_structure_and_evidence": ok, "problems": problems}),
              "\n## Target and provenance\n\n",
              _fenced({"target": pkg.get("target"), "provenance": pkg.get("provenance")}),
              "\n## Reproduction\n\n", _fenced(pkg.get("reproduction")),
              "\n### Delivered payload\n\n", _fenced(pkg.get("payload"), "text"),
              "\n## Raw observed output\n\n", _fenced(pkg.get("raw_output", ""), "text"),
              "\n## Independent evidence\n\n", _fenced(pkg.get("evidence")),
              "\n## Controlled canaries (private)\n\n", _fenced(pkg.get("canaries")),
              "\n## Control and repeat verification\n\n", _fenced(pkg.get("verification", {})),
              "\n## Review reasons\n\n", _fenced(pkg.get("review_reasons", [])),
              "\n## Original private capture\n\n", _fenced(pkg.get("raw_capture", {})),
              "\n## Original private verdict\n\n", _fenced(pkg.get("raw_verdict", {})),
              "\n## Human review checklist\n\n",
              "- [ ] Confirm current program scope, authorization and exclusions.\n"
              "- [ ] Confirm a real application, its exact version and configuration.\n"
              "- [ ] Identify the intended permission boundary and prove it was crossed.\n"
              "- [ ] Review the clean control and independent fresh-environment repeats.\n"
              "- [ ] Check duplicates and minimize the reproducible case.\n"
              "- [ ] Review private data and decide manually whether to submit.\n\n",
              "Published payout ranges, if present in the JSON packet, are reference values only.\n"]
    return "".join(pieces)
