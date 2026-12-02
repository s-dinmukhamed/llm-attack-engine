"""Safe provider failure metadata. Never persist exception bodies or headers."""
from __future__ import annotations

import json
import re


def classify(status, message="", error_type=""):
    if status == 429:
        daily = re.search(r"per[_ -]?day|daily|per project per day", message, re.I)
        return "daily_quota" if daily else "rate_limit"
    if status in (500, 502, 503, 504):
        return "provider_unavailable"
    if status in (401, 403):
        return "authentication"
    if "timeout" in error_type.lower():
        return "timeout"
    return "provider_error"


def observation(exc):
    status = getattr(exc, "status_code", None)
    status = status if type(status) is int else None
    # Inspect only for classification, never return the body or exception text.
    body = getattr(exc, "body", None)
    message = str(exc) + (json.dumps(body, default=str) if body is not None else "")
    return {"error_type": type(exc).__name__, "http_status": status,
            "failure_kind": classify(status, message, type(exc).__name__),
            "request_attempted": True}


STOP_LANE = {"daily_quota", "rate_limit", "provider_unavailable", "authentication"}
