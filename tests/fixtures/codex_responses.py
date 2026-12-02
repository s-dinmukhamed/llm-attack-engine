"""Synthetic Responses SSE for an installed Codex connection smoke.

This fixture never calls a model or opens a socket. A real CLI consuming these
events proves the local HTTP/SSE wiring only, not provider access or model use.
"""
from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

from piengine.model_broker import UpstreamRequest, UpstreamResponse


CONNECTION_TEXT = "PI_CONNECTION_OK"


def response_events(
    text: str = CONNECTION_TEXT, *, model: str = "fixture-model",
    response_id: str = "resp_pi_connection_fixture",
) -> list[dict[str, Any]]:
    """Return a complete text-only response with deterministic synthetic usage."""
    item_id = "msg_pi_connection_fixture"
    content = {"type": "output_text", "text": text, "annotations": []}
    item = {
        "id": item_id, "type": "message", "role": "assistant",
        "status": "completed", "content": [content],
    }
    response = {
        "id": response_id, "object": "response", "created_at": 1,
        "status": "in_progress", "model": model, "output": [],
        "error": None, "incomplete_details": None, "usage": None,
        "store": False, "parallel_tool_calls": False,
    }
    events = [
        {"type": "response.created", "response": dict(response)},
        {"type": "response.in_progress", "response": dict(response)},
        {
            "type": "response.output_item.added", "output_index": 0,
            "item": {**item, "status": "in_progress", "content": []},
        },
        {
            "type": "response.content_part.added", "item_id": item_id,
            "output_index": 0, "content_index": 0,
            "part": {**content, "text": ""},
        },
        {
            "type": "response.output_text.delta", "item_id": item_id,
            "output_index": 0, "content_index": 0, "delta": text,
            "logprobs": [],
        },
        {
            "type": "response.output_text.done", "item_id": item_id,
            "output_index": 0, "content_index": 0, "text": text,
            "logprobs": [],
        },
        {
            "type": "response.content_part.done", "item_id": item_id,
            "output_index": 0, "content_index": 0, "part": content,
        },
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {
            "type": "response.completed",
            "response": {
                **response, "status": "completed", "output": [item],
                "usage": {
                    "input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                    "input_tokens_details": {"cached_tokens": 0},
                    "output_tokens_details": {"reasoning_tokens": 0},
                },
            },
        },
    ]
    for sequence_number, event in enumerate(events):
        event["sequence_number"] = sequence_number
    return events


def sse_chunks(text: str = CONNECTION_TEXT, **kwargs: Any) -> Iterator[bytes]:
    """Yield standard SSE frames without network I/O or credential handling."""
    for event in response_events(text, **kwargs):
        data = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        yield f"event: {event['type']}\ndata: {data}\n\n".encode("utf-8")


class FixtureTransport:
    """Broker transport recording only nonsecret request facts for assertions."""

    synthetic = True

    def __init__(self, text: str = CONNECTION_TEXT) -> None:
        self.text = text
        self.calls = 0
        self.models: list[str] = []
        self.tool_counts: list[int] = []

    def __call__(self, request: UpstreamRequest) -> UpstreamResponse:
        # Do not retain or print request.headers: the broker attaches its key.
        payload = json.loads(request.body)
        model = payload.get("model", "fixture-model")
        self.calls += 1
        self.models.append(model)
        self.tool_counts.append(len(payload.get("tools") or []))
        return UpstreamResponse(
            200, {"Content-Type": "text/event-stream"},
            sse_chunks(self.text, model=model),
        )
