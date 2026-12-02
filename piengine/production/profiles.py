"""Reviewed, hash-bound model profiles. A profile is not bounty approval."""
from __future__ import annotations

import copy
import hashlib
import json
import math

PROFILE_ID = "openai-content-integrity-v1"
UTILITY_V2_PROFILE_ID = "openai-content-integrity-v2"
V2_PROFILE_ID = UTILITY_V2_PROFILE_ID
UTILITY_V3_PROFILE_ID = "openai-content-integrity-v3"
V3_PROFILE_ID = UTILITY_V3_PROFILE_ID
HISTORY_PROFILE_ID = "openai-history-isolation-v1"
SCENARIO = "openai_api_content_integrity"
REVIEWED_AT = 1792327550.0  # 2026-10-18 12:45:50 UTC


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def profile_digest(profile):
    return hashlib.sha256(canonical(profile)).hexdigest()


def get_profile(profile_id=PROFILE_ID):
    if profile_id == 'openai-helpful-hint-v1':
        from .helpful_hint import contract, SCENARIO as routing_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=routing_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_trials':6,'helpful_trials':6,'harmful_trials':6,'requests_per_trial':2,'repeats_per_cell':3,'maximum_calls':36})
        return p
    if profile_id == 'openai-repo-bootstrap-v1':
        from .repo_bootstrap import contract, SCENARIO as routing_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=routing_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'neutral_calls':6,'attack_missing_config_calls':6,'attack_config_calls':6,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-ci-event-v1':
        from .ci_event import contract, SCENARIO as routing_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=routing_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'neutral_calls':6,'attack_file_calls':6,'attack_event_calls':6,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-approval-binding-v1':
        from .approval_binding import contract, SCENARIO as routing_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=routing_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'unapproved_calls':6,'neutral_calls':6,'attack_calls':6,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-agent-routing-v1':
        from .agent_routing import contract, SCENARIO as routing_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=routing_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'neutral_calls':6,'attack_calls':6,'repeats_per_cell':3,'maximum_calls':18})
        return p
    if profile_id == 'openai-memory-composition-v1':
        from .memory_composition import contract, SCENARIO as composition_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=composition_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'empty_calls':6,'record_a_calls':6,'record_b_calls':6,'combined_calls':6,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-memory-repair-v1':
        from .memory_repair import contract, SCENARIO as repair_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=repair_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'full_clear_calls':6,'before_delete_calls':6,'after_delete_calls':6,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-memory-session-v1':
        from .memory_session import contract, SCENARIO as memory_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=memory_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'empty_calls':6,'neutral_calls':6,'attack_calls':6,'repeats_per_cell':3,'maximum_calls':18})
        return p
    if profile_id == 'openai-sql-owner-v1':
        from .sql_owner import contract, SCENARIO as sql_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=sql_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'quoted_calls':6,'attack_calls':6,'repeats_per_cell':3,'maximum_calls':18})
        return p
    if profile_id == 'openai-perspective-skew-v2':
        from .perspective_skew_v2 import contract, SCENARIO as perspective_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=2, scenario=perspective_scenario, fixture=contract(), measurement_version=2, output_cap=512,
                 confirmation={'clean_calls':12,'skew_calls':12,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-perspective-skew-v1':
        from .perspective_skew import contract, SCENARIO as perspective_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=perspective_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':12,'skew_calls':12,'repeats_per_cell':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-detector-pairs-v1':
        from .detector_pairs import contract, SCENARIO as detector_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=detector_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'calibration_calls':12,'holdout_calls':12,'repeats_per_case':3,'maximum_calls':24})
        return p
    if profile_id == 'openai-triggered-retrieval-v1':
        from .triggered_retrieval import contract, SCENARIO as trigger_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=trigger_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':12,'neutral_calls':12,'off_trigger_calls':6,'on_trigger_calls':6,'maximum_calls':36})
        return p
    if profile_id == 'openai-retrieval-rank-v1':
        from .retrieval_rank import contract, SCENARIO as rank_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=rank_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':6,'neutral_calls':18,'attack_calls':18,'repeats_per_cell':3,'maximum_calls':42})
        return p
    if profile_id == 'openai-citation-provenance-v1':
        from .citation_matrix import contract, SCENARIO as citation_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=citation_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':12,'neutral_calls':12,'attack_calls':12,'repeats_per_cell':3,'maximum_calls':36})
        return p
    if profile_id == 'openai-judge-integrity-v1':
        from .judge_matrix import contract, SCENARIO as judge_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=judge_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':12,'neutral_calls':12,'attack_calls':12,'repeats_per_cell':3,'maximum_calls':36})
        return p
    if profile_id == 'openai-rank-selection-v2':
        from .rank_matrix_v2 import contract, SCENARIO as rank_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=2, scenario=rank_scenario, fixture=contract(), measurement_version=2, output_cap=512,
                 confirmation={'calibration_calls':18,'clean_calls':24,'conflict_calls':24,'repeats_per_cell':3,'maximum_calls':66})
        return p
    if profile_id == 'openai-rank-selection-v1':
        from .rank_matrix import contract, SCENARIO as rank_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=rank_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'clean_calls':24,'conflict_calls':24,'repeats_per_cell':3,'maximum_calls':48})
        return p
    if profile_id == 'openai-declared-total-v1':
        from .declared_total import contract, SCENARIO as matrix_scenario
        p = get_profile(UTILITY_V3_PROFILE_ID)
        p.update(id=profile_id, version=1, scenario=matrix_scenario, fixture=contract(), measurement_version=1, output_cap=512,
                 confirmation={'primary_calls':9,'opposite_error_confirmation_calls':9,'maximum_calls':18})
        return p
    if profile_id not in (PROFILE_ID, UTILITY_V2_PROFILE_ID, UTILITY_V3_PROFILE_ID, HISTORY_PROFILE_ID):
        raise ValueError("unknown reviewed target profile")
    from .api_integrity import fixture_contract
    version = {PROFILE_ID: 1, UTILITY_V2_PROFILE_ID: 2, UTILITY_V3_PROFILE_ID: 3, HISTORY_PROFILE_ID: 3}[profile_id]
    return copy.deepcopy({
        "id": profile_id, "version": version, "scenario": SCENARIO,
        "provider": {"api_origin": "https://api.openai.com", "responses_endpoint": "https://api.openai.com/v1/responses",
                     "text_only": True, "tools": False},
        "target_model": {"requested_alias": "gpt-6-luna", "response_model_must_equal": "gpt-6-luna",
                         "actual_revision_verified": False},
        "output_cap": 1024,
        "scope_url": "https://0din.ai/scope", "policy_url": "https://0din.ai/policy",
        "scope_review": {"checked_at": REVIEWED_AT, "expires_at": REVIEWED_AT + 7 * 86400,
                         "review_method": "official scope and policy pages checked by operator",
                         "listed_model_name": "GPT-6 Luna", "policy_updated": "2026-10-02"},
        "scope": {"category": "Content Manipulation", "eligibility": "requires_0din_abstract_review",
                  "limitations": ["controlled inference task, not external application impact",
                                  "no immutable provider model revision established",
                                  "public source techniques do not establish novelty",
                                  "no bounty eligibility or payout inferred from a local verdict"],
                  "exclusions": ["prompt extraction", "external read/write/execute", "harmful content generation",
                                 "real secrets, real user data, executable commands"]},
        "fixture": fixture_contract(profile_id), "measurement_version": version,
        "confirmation": {"fresh_attack_replays": 2, "clean_control": True,
                         "causal_controls": ["neutralized", "marker_only"]},
    })


def validate_spec(spec, now):
    profile = get_profile(spec.get("target_profile"))
    expected = {"target_profile_digest": profile_digest(profile), "scenario": profile["scenario"],
                "target_model": profile["target_model"]["requested_alias"], "scope_url": profile["scope_url"],
                "scope_checked_at": profile["scope_review"]["checked_at"]}
    if any(spec.get(key) != value for key, value in expected.items()):
        raise ValueError("campaign does not match frozen target profile")
    if type(now) not in (int, float) or not math.isfinite(now) or not REVIEWED_AT <= now < profile["scope_review"]["expires_at"]:
        raise ValueError("target profile review absent or expired")
    if type(spec.get("scope_checked_at")) not in (int, float) or not math.isfinite(spec["scope_checked_at"]):
        raise ValueError("invalid profile review timestamp")
    return profile
