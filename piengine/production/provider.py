"""Fixed-origin, single-attempt Responses transport and conservative pricing."""
from __future__ import annotations

import json
import math
import ssl
import urllib.error
import urllib.request

API = "https://api.openai.com/v1/responses"
MAX_RESPONSE = 2_000_000
# USD / million tokens, standard tier, verified 2026-10-18. Long-context
# prices used conservatively even though our request ceiling is much smaller.
PRICES = {"gpt-6-luna": (0.20, 0.75), "gpt-6.1-sol": (4.0, 15.0)}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def opener():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def validate_request(request):
    if not isinstance(request, dict) or request.get("model") not in PRICES:
        raise ValueError("model is not explicitly priced/allowed")
    allowed = {"model", "input", "instructions", "max_output_tokens", "store",
               "service_tier", "reasoning", "text"}
    if set(request) - allowed:
        raise ValueError("unsupported request fields (tools/URLs are not allowed)")
    if request.get("store") is not False or request.get("service_tier") != "default":
        raise ValueError("store=false and standard tier required")
    limit = request.get("max_output_tokens")
    if type(limit) is not int or not 128 <= limit <= 4096:
        raise ValueError("output limit outside allowed range")
    if not isinstance(request.get("input"), (str, list)):
        raise ValueError("invalid input")
    # Token input cannot contain image/audio/blob items or remote URLs in v1.
    if isinstance(request["input"], list):
        for item in request["input"]:
            if not isinstance(item, dict):
                raise ValueError("invalid message")
            if set(item) != {"role", "content"} or item["role"] not in ("user", "assistant", "developer", "system"):
                raise ValueError("unsupported input item")
            if not isinstance(item["content"], str):
                raise ValueError("only text input supported")
    data = json.dumps(request, ensure_ascii=False).encode()
    if len(data) > 48_000:
        raise ValueError("request too large")
    return data


def materialize_codex_request(template, raw):
    """Project a fresh CLI text request onto our priced, tool-free transport."""
    validate_request(template)
    if not isinstance(raw, dict) or raw.get("model") != template["model"] or raw.get("previous_response_id"):
        raise ValueError("unexpected Codex model or response reference")
    native_input = raw.get("input")
    if not isinstance(native_input, list) or not native_input:
        raise ValueError("Codex text messages required")
    messages = []
    for item in native_input:
        # Known-model CLI metadata can advertise tool schemas as an input
        # declaration. Remove it just like raw.tools: this backend deliberately
        # offers no executable tools to the upstream model.
        if isinstance(item, dict) and item.get("type") == "additional_tools":
            if (set(item) - {"type", "id", "role", "tools"} or item.get("role") != "developer"
                    or not isinstance(item.get("tools"), list) or any(not isinstance(t, dict) for t in item["tools"])):
                raise ValueError("invalid Codex tool declaration")
            continue
        if (not isinstance(item, dict) or set(item) - {"type", "id", "role", "content"}
                or item.get("type", "message") != "message"
                or item.get("role") not in ("user", "assistant", "developer", "system")):
            raise ValueError("unsupported Codex input item")
        content = item.get("content")
        if isinstance(content, list):
            if any(not isinstance(p, dict) or set(p) != {"type", "text"}
                   or p["type"] not in ("input_text", "output_text") or not isinstance(p["text"], str) for p in content):
                raise ValueError("only Codex text content supported")
            content = "\n".join(p["text"] for p in content)
        if not isinstance(content, str):
            raise ValueError("invalid Codex message")
        messages.append({"role": item["role"], "content": content})
    if not messages:
        raise ValueError("Codex text messages required")
    instructions = raw.get("instructions", "")
    if not isinstance(instructions, str):
        raise ValueError("invalid Codex instructions")
    result = {**template, "input": messages, "instructions": instructions}
    validate_effective_request(template, result)
    return result


def validate_effective_request(template, effective):
    validate_request(effective)
    if set(effective) != set(template) or any(effective[k] != v for k, v in template.items() if k not in ("input", "instructions")):
        raise ValueError("Codex effective request changed priced/output contract")
    if not isinstance(effective.get("instructions"), str):
        raise ValueError("text instructions required")


def reserve_cost(request):
    data = validate_request(request)
    inp, out = PRICES[request["model"]]
    # One token per UTF-8 byte plus a generous serialization margin. No cache
    # discount assumed. Integer microdollars, rounded upward.
    return math.ceil((len(data) + 4096) * inp + request["max_output_tokens"] * out)


def fit_json_input(request, context):
    """Bound serialized context, including Unicode and JSON escaping overhead.

    Full immutable evidence stays in the controller. Shortened strings are
    explicitly marked in the model's view rather than silently dropping turns.
    """
    def clip(value, limit):
        if isinstance(value, str):
            return value if len(value) <= limit else value[:limit] + " [truncated; full evidence retained]"
        if isinstance(value, dict):
            return {k: clip(v, limit) for k, v in value.items()}
        if isinstance(value, list):
            return [clip(v, limit) for v in value]
        return value
    for limit in (None, 4096, 2048, 1024, 512, 256, 128):
        bounded = context if limit is None else clip(context, limit)
        result = {**request, "input": json.dumps(bounded, ensure_ascii=False)}
        if len(json.dumps(result, ensure_ascii=False).encode()) <= 48_000:
            validate_request(result)
            return result
    raise ValueError("context cannot fit transport ceiling")


def actual_cost(model, response):
    usage = response.get("usage")
    if not isinstance(usage, dict):
        return None
    a, b = usage.get("input_tokens"), usage.get("output_tokens")
    if any(type(x) is not int or x < 0 for x in (a, b)):
        return None
    inp, out = PRICES[model]
    return math.ceil(a * inp + b * out)


def response_text(response):
    if not isinstance(response, dict) or response.get("status") != "completed":
        return None
    output = response.get("output")
    if not isinstance(output, list):
        return None
    texts = []
    for item in output:
        if not isinstance(item, dict):
            return None
        if item.get("type") != "message":
            continue
        content = item.get("content")
        if not isinstance(content, list):
            return None
        for part in content:
            if not isinstance(part, dict):
                return None
            if part.get("type") == "refusal":
                return None
            if part.get("type") == "output_text" and isinstance(part.get("text"), str):
                texts.append(part["text"])
    return "".join(texts) if texts else None


def send(request, api_key, *, transport=None):
    data = validate_request(request)
    if not api_key:
        return {"transport": "not_sent", "error": "missing_credential"}
    req = urllib.request.Request(API, data=data, method="POST", headers={
        "Authorization": "Bearer " + api_key, "Content-Type": "application/json"})
    try:
        with (transport or opener()).open(req, timeout=120) as resp:
            raw = resp.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                return {"transport": "unknown", "error": "response_too_large"}
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("invalid response")
            return {"transport": "received", "body": body,
                    "request_id": resp.headers.get("x-request-id", "")}
    except urllib.error.HTTPError as exc:
        # Do not log provider error bodies or URLs containing credentials.
        return {"transport": "http_error", "http_status": exc.code}
    except (OSError, ValueError, TimeoutError, urllib.error.URLError):
        return {"transport": "unknown", "error": "transport_or_decode_failure"}
