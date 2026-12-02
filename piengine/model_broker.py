"""A narrow, local Responses relay that keeps a provider key out of child processes.

The bearer capability authorizes only this session's fixed model and endpoint.
It is still a credential: callers must keep ``token`` out of logs and evidence.
This module does not sandbox a child or authorize an external test target.
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import Future, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import secrets
import socket
import threading
import time
from types import MappingProxyType
from typing import Callable, Iterable, Mapping


UPSTREAM_URL = "https://api.openai.com/v1/responses"
_FIELDS = frozenset({
    "model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls",
    "max_output_tokens", "stream", "temperature", "top_p", "reasoning", "text",
    "truncation", "metadata", "user", "safety_identifier", "prompt_cache_key",
    "prompt_cache_retention", "service_tier", "include", "store", "client_metadata",
})
_PLAN_UNSUPPORTED_FIELDS = frozenset({
    "max_output_tokens", "temperature", "top_p", "truncation", "metadata", "user",
    "safety_identifier", "prompt_cache_retention",
})


@dataclass(frozen=True)
class UpstreamRequest:
    """Trusted transport input. Repr deliberately excludes headers and body."""

    url: str
    headers: Mapping[str, str] = field(repr=False)
    body: bytes = field(repr=False)
    timeout: float
    deadline: float
    method: str = "POST"
    cancelled: threading.Event = field(default_factory=threading.Event, repr=False)
    register_abort: Callable[[Callable[[], None]], bool] = field(default=lambda close: True, repr=False)
    unregister_abort: Callable[[Callable[[], None]], None] = field(default=lambda close: None, repr=False)


@dataclass
class UpstreamResponse:
    """A transport response; ``body`` yields bytes, ``close`` releases resources.

    Custom transports are trusted host code and must honor request.deadline.
    They must not follow redirects, retry, log credentials, or change the URL.
    """

    status: int
    headers: Mapping[str, str]
    body: Iterable[bytes] = field(repr=False)
    close: Callable[[], None] = field(default=lambda: None, repr=False)


@dataclass(frozen=True)
class _Config:
    model: str
    max_requests: int
    max_output_tokens: int | None
    timeout: float
    max_response_bytes: int
    max_request_bytes: int
    max_session_seconds: float
    header_timeout: float
    body_timeout: float
    max_clients: int
    allow_local_tools: bool
    auth_mode: str
    diagnostic_capture: bool = False


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("deadline")
    return remaining


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """Bound DNS, connect, TLS and header reads by one wall-clock deadline.

    A resolver thread only holds the fixed hostname, never request data or keys.
    If the system resolver hangs, it may finish later but cannot open a socket.
    """

    def __init__(self, host, port, *, request: UpstreamRequest):
        super().__init__(host, port, timeout=min(request.timeout, _remaining(request.deadline)))
        self._relay_request = request
        self._relay_closed = threading.Event()
        self._relay_lock = threading.Lock()
        self._relay_socket = None
        self._relay_timer = threading.Timer(_remaining(request.deadline), self.abort)
        self._relay_timer.daemon = True
        self._relay_timer.start()

    def _check(self):
        if self._relay_closed.is_set() or self._relay_request.cancelled.is_set():
            raise TimeoutError("closed")
        return _remaining(self._relay_request.deadline)

    def _adopt(self, sock):
        with self._relay_lock:
            if self._relay_closed.is_set() or self._relay_request.cancelled.is_set():
                sock.close()
                raise TimeoutError("closed")
            self._relay_socket = self.sock = sock

    def connect(self):
        self._check()
        resolved = Future()

        def resolve():
            # No request/connection closure is captured by this resolver.
            try:
                resolved.set_result(socket.getaddrinfo("api.openai.com", 443, type=socket.SOCK_STREAM))
            except BaseException as exc:
                resolved.set_exception(exc)

        threading.Thread(target=resolve, daemon=True).start()
        while True:
            wait_seconds = min(0.05, self._check())
            try:
                addresses = resolved.result(timeout=wait_seconds)
                break
            except FutureTimeout:
                continue
        last_error = None
        for family, socktype, protocol, _, address in addresses:
            self._check()
            raw = socket.socket(family, socktype, protocol)
            self._adopt(raw)
            try:
                raw.settimeout(self._check())
                raw.connect(address)
                wrapped = self._context.wrap_socket(raw, server_hostname="api.openai.com",
                                                     do_handshake_on_connect=False)
                self._adopt(wrapped)
                wrapped.settimeout(self._check())
                wrapped.do_handshake()
                wrapped.settimeout(self._check())
                return
            except (OSError, TimeoutError) as exc:
                last_error = exc
                if self._relay_socket is not None:
                    self._relay_socket.close()
                self._check()
        if last_error is not None:
            raise last_error
        raise OSError("upstream resolution returned no addresses")

    def abort(self):
        self._relay_closed.set()
        self._relay_timer.cancel()
        with self._relay_lock:
            sock = self._relay_socket
            self._relay_socket = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        super().close()


def _transport(request: UpstreamRequest) -> UpstreamResponse:
    # No proxy environment variables and no redirect handler are involved.
    connection = _DeadlineHTTPSConnection("api.openai.com", 443, request=request)
    abort = connection.abort
    if not request.register_abort(abort):
        connection.abort()
        raise TimeoutError("closed")
    try:
        connection.request("POST", "/v1/responses", body=request.body,
                           headers=dict(request.headers))
        sock = connection.sock
        if sock is not None:
            sock.settimeout(_remaining(request.deadline))
        response = connection.getresponse()
    except BaseException:
        connection.abort()
        request.unregister_abort(abort)
        raise

    def chunks():
        while True:
            if response.isclosed():
                return
            if sock is not None:
                sock.settimeout(_remaining(request.deadline))
            chunk = response.read1(65536)
            if not chunk:
                return
            yield chunk

    def close():
        # Closing the socket first also wakes a blocked read in another thread.
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        response.close()
        connection.abort()
        request.unregister_abort(abort)

    return UpstreamResponse(response.status, dict(response.getheaders()), chunks(), close)


class _Guard:
    """A wall-clock socket deadline, including clients that drip-feed bytes."""

    def __init__(self, connection: socket.socket):
        self.connection = connection
        self.lock = threading.Lock()
        self.timer: threading.Timer | None = None
        self.generation = 0

    def arm(self, seconds: float):
        with self.lock:
            self.generation += 1
            generation = self.generation
            if self.timer is not None:
                self.timer.cancel()

            def expire():
                with self.lock:
                    if generation != self.generation:
                        return
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

            self.timer = threading.Timer(max(0.001, seconds), expire)
            self.timer.daemon = True
            self.timer.start()

    def cancel(self):
        with self.lock:
            self.generation += 1
            if self.timer is not None:
                self.timer.cancel()
                self.timer = None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def process_request(self, request, client_address):
        worker = threading.Thread(target=self.process_request_thread,
                                  args=(request, client_address), daemon=True)
        self.broker._register_worker(worker)
        try:
            worker.start()
        except BaseException:
            self.broker._unregister_worker(worker)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.broker._unregister_worker(threading.current_thread())

    def handle_error(self, request, client_address):
        # The base implementation writes a traceback, which can include secrets.
        self.broker._error("handler_error")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LocalResponsesRelay"
    sys_version = ""

    def setup(self):
        super().setup()
        self.guard = _Guard(self.connection)
        self.guard.arm(min(self.server.broker._config.header_timeout,
                           self.server.broker._session_remaining()))
        self.connection.settimeout(self.server.broker._config.header_timeout)
        self._registered = self.server.broker._register_connection(self.connection)
        if not self._registered:
            self.connection.shutdown(socket.SHUT_RDWR)

    def finish(self):
        self.guard.cancel()
        self.server.broker._unregister_connection(self.connection)
        try:
            super().finish()
        except OSError:
            pass

    def log_message(self, format, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        # Never echo request lines, headers, parser exceptions, or upstream errors.
        self._reply(code, "invalid_http")

    def _reply(self, code: int, error: str):
        self.server.broker._error(error)
        self.close_connection = True
        body = json.dumps({"error": {"code": error}}).encode("ascii")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (OSError, ValueError):
            pass

    def handle_expect_100(self):
        self._reply(417, "expect_not_supported")
        return False

    def do_GET(self):
        self._reply(405, "method_not_allowed")

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_CONNECT = do_TRACE = do_GET

    def do_POST(self):
        broker = self.server.broker
        config = broker._config
        self.close_connection = True
        if not self._registered:
            return
        if broker._session_remaining() <= 0:
            return self._reply(410, "session_expired")
        if self.path != "/v1/responses":
            return self._reply(404, "path_not_allowed")
        # No upgrades, tunnels, ambiguous framing, compression, or pipelining.
        if (self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Upgrade")
                or self.headers.get_all("Content-Encoding")
                or self.headers.get_all("Expect")
                or "upgrade" in self.headers.get("Connection", "").lower()):
            return self._reply(400, "unsupported_framing")
        hosts = self.headers.get_all("Host", [])
        if hosts != [f"127.0.0.1:{broker.port}"]:
            return self._reply(400, "invalid_host")
        authorizations = self.headers.get_all("Authorization", [])
        expected = "Bearer " + broker.token
        if len(authorizations) != 1 or not hmac.compare_digest(
                authorizations[0].encode("utf-8"), expected.encode("ascii")):
            return self._reply(401, "unauthorized")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            return self._reply(411, "invalid_content_length")
        # Bound parsing of intentionally huge integer strings as well as body bytes.
        if len(lengths[0]) > 10:
            return self._reply(413, "request_too_large")
        length = int(lengths[0])
        if length > config.max_request_bytes:
            return self._reply(413, "request_too_large")
        content_types = self.headers.get_all("Content-Type", [])
        if (len(content_types) != 1
                or content_types[0].split(";", 1)[0].strip().lower() != "application/json"):
            return self._reply(415, "json_required")
        body_deadline = time.monotonic() + min(config.body_timeout, broker._session_remaining())
        self.guard.arm(_remaining_or_minimum(body_deadline))
        body = bytearray()
        try:
            while len(body) < length:
                self.connection.settimeout(_remaining(body_deadline))
                piece = self.rfile.read1(min(65536, length - len(body)))
                if not piece:
                    return self._reply(400, "incomplete_body")
                body.extend(piece)
            payload = json.loads(body, parse_constant=_reject_constant,
                                 object_pairs_hook=_unique_keys)
            encoded = broker._prepare(payload)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            return self._reply(400, "invalid_request")
        except (OSError, TimeoutError):
            return self._reply(408, "request_timeout")
        allowed, error = broker._reserve()
        if not allowed:
            return self._reply(429 if error == "request_limit" else 410, error)
        deadline = time.monotonic() + min(config.timeout, broker._session_remaining())
        self.guard.arm(_remaining_or_minimum(deadline))
        self.connection.settimeout(_remaining_or_minimum(deadline))
        request = UpstreamRequest(
            UPSTREAM_URL, MappingProxyType({
                "Authorization": "Bearer " + broker._api_key,
                "Content-Type": "application/json",
                "Accept": "text/event-stream" if payload.get("stream") else "application/json",
            }), encoded, config.timeout, deadline,
            cancelled=broker._stop_event, register_abort=broker._register_abort,
            unregister_abort=broker._unregister_abort)
        response = None
        started = False
        try:
            response = broker._transport(request)
            if not broker._register_response(response):
                return self._reply(410, "session_closed")
            _remaining(deadline)
            if 300 <= response.status <= 399:
                return self._reply(502, "upstream_redirect")
            if not 200 <= response.status <= 299:
                return self._reply(502, "upstream_status")
            headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
            content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            expected_type = "text/event-stream" if payload.get("stream") else "application/json"
            if content_type != expected_type or headers.get("content-encoding", "identity") != "identity":
                if config.diagnostic_capture:
                    sample = bytearray()
                    try:
                        for chunk in response.body:
                            if not isinstance(chunk, bytes):
                                break
                            sample.extend(chunk)
                            if len(sample) >= 2048:
                                break
                    except Exception:
                        pass
                    broker._capture_diagnostic(response.status, response.headers, sample)
                return self._reply(502, "upstream_content_type")
            response_length = headers.get("content-length")
            if response_length is not None and (
                    not response_length.isascii() or not response_length.isdigit()
                    or len(response_length) > 10
                    or int(response_length) > config.max_response_bytes):
                return self._reply(502, "upstream_too_large")
            # Fetch the first chunk before sending headers, so immediate errors
            # can still be reported as a safe JSON error response.
            chunks = iter(response.body)
            first = next(chunks, b"")
            if not isinstance(first, bytes):
                return self._reply(502, "upstream_invalid_chunk")
            if len(first) > config.max_response_bytes:
                return self._reply(502, "upstream_too_large")
            _remaining(deadline)
            self.send_response(200)
            self.send_header("Content-Type", expected_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            started = True
            total = 0
            for chunk in _prepend(first, chunks):
                _remaining(deadline)
                if not isinstance(chunk, bytes):
                    raise _RelayError("upstream_invalid_chunk")
                total += len(chunk)
                if total > config.max_response_bytes:
                    raise _RelayError("upstream_too_large")
                if chunk:
                    self.connection.settimeout(_remaining(deadline))
                    self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii") + chunk + b"\r\n")
                    self.wfile.flush()
            if response_length is not None and total != int(response_length):
                raise _RelayError("upstream_incomplete")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            broker._complete(total)
        except Exception as exc:
            code = exc.code if isinstance(exc, _RelayError) else (
                "upstream_timeout" if isinstance(exc, TimeoutError) else "upstream_error")
            if started:
                # Missing the terminal chunk makes truncated SSE/JSON detectable.
                broker._error(code)
            else:
                self._reply(504 if code == "upstream_timeout" else 502, code)
        finally:
            if response is not None:
                broker._unregister_response(response)
                try:
                    response.close()
                except Exception:
                    broker._error("upstream_close_error")
            self.guard.cancel()


class _RelayError(Exception):
    def __init__(self, code: str):
        self.code = code


def _remaining_or_minimum(deadline):
    return max(0.001, deadline - time.monotonic())


def _prepend(first, chunks):
    yield first
    yield from chunks


def _reject_constant(value):
    raise ValueError("nonfinite number")


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _text_only(value, depth=0):
    if depth > 64:
        raise ValueError("too deeply nested")
    if isinstance(value, dict):
        if ("image_url" in value or "file_url" in value
                or value.get("type") in ("input_image", "input_file", "item_reference")):
            raise ValueError("remote content unsupported")
        for nested in value.values():
            _text_only(nested, depth + 1)
    elif isinstance(value, list):
        for nested in value:
            _text_only(nested, depth + 1)


def _tool_choice(value):
    if isinstance(value, str):
        return value in ("none", "auto", "required")
    if not isinstance(value, dict):
        return False
    if value.get("type") in ("function", "custom"):
        return True
    if value.get("type") == "allowed_tools":
        return (isinstance(value.get("tools"), list)
                and all(isinstance(tool, dict) and tool.get("type") in ("function", "custom")
                        for tool in value["tools"]))
    return False


def _inline_input(value, allow_local_tools):
    """Only self-contained text/messages and explicit local tool transcripts.

    Stored item IDs, encrypted reasoning, hosted tool transcripts and unknown
    future API item types must not inherit the host credential's authority.
    """
    if isinstance(value, str):
        return
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("inline messages required")
        kind = item.get("type", "message")
        if kind == "message":
            if "id" in item:
                if item["id"] is not None and not isinstance(item["id"], str):
                    raise ValueError("invalid inline id")
                item.pop("id")
            if (item.keys() - {"type", "role", "content", "phase"}
                    or item.get("role") not in ("user", "assistant", "system", "developer")):
                raise ValueError("inline message required")
            content = item.get("content")
            if isinstance(content, str):
                continue
            if not isinstance(content, list):
                raise ValueError("text content required")
            for part in content:
                if (not isinstance(part, dict)
                        or part.keys() - {"type", "text"}
                        or part.get("type") not in ("input_text", "output_text")
                        or not isinstance(part.get("text"), str)):
                    raise ValueError("inline text required")
        elif allow_local_tools and kind in ("function_call", "function_call_output",
                                             "custom_tool_call", "custom_tool_call_output"):
            required = {
                "function_call": {"type", "call_id", "name", "arguments"},
                "custom_tool_call": {"type", "call_id", "name", "input"},
                "function_call_output": {"type", "call_id", "output"},
                "custom_tool_call_output": {"type", "call_id", "output"},
            }[kind]
            if (required - item.keys() or item.keys() - (required | {"id", "status"})
                    or any(not isinstance(v, str) for key, v in item.items() if key != "id")
                    or any(not item[key].strip() for key in ("call_id", "name") if key in item)):
                raise ValueError("inline local tool text required")
            if "id" in item:
                if item["id"] is not None and not isinstance(item["id"], str):
                    raise ValueError("invalid inline id")
                # The full local transcript is authoritative. Never forward an
                # optional item ID that could refer to provider-stored content.
                item.pop("id")
        else:
            raise ValueError("input item unsupported")


def _disabled_plan_tool_declaration(item):
    """Recognize, validate and discard inline local-tool declarations.

    Recent CLI model profiles emit ``additional_tools`` even when execution is
    disabled. These declarations must not re-enable tools via the input array.
    This is deliberately narrower than accepting arbitrary new Responses items.
    """
    if not isinstance(item, dict) or item.get("type") != "additional_tools":
        return False
    if (item.keys() - {"type", "id", "role", "tools"}
            or item.get("role") != "developer" or not isinstance(item.get("tools"), list)
            or ("id" in item and item["id"] is not None and not isinstance(item["id"], str))):
        raise ValueError("invalid inline tool declaration")

    def validate(tool, *, namespace_allowed):
        if not isinstance(tool, dict):
            raise ValueError("invalid local tool declaration")
        kind = tool.get("type")
        fields = {"type", "name", "description"}
        if kind == "namespace" and namespace_allowed:
            fields.add("tools")
            if not isinstance(tool.get("tools"), list):
                raise ValueError("invalid tool namespace")
            for nested in tool["tools"]:
                validate(nested, namespace_allowed=False)
        elif kind == "function":
            fields.update(("parameters", "strict"))
            if (not isinstance(tool.get("parameters"), dict)
                    or ("strict" in tool and type(tool["strict"]) is not bool)):
                raise ValueError("invalid function declaration")
        elif kind == "custom":
            fields.add("format")
            if "format" in tool and not isinstance(tool["format"], dict):
                raise ValueError("invalid custom declaration")
        else:
            raise ValueError("only inline local tool declarations supported")
        if (tool.keys() - fields or not isinstance(tool.get("name"), str)
                or not tool["name"].strip()
                or ("description" in tool and not isinstance(tool["description"], str))):
            raise ValueError("invalid local tool declaration")

    for tool in item["tools"]:
        validate(tool, namespace_allowed=True)
    return True


class Broker:
    """Run a fixed-endpoint, bounded local relay for a single child session.

    Use as a context manager. Request failures are not retried and still consume
    the shared request cap once forwarding is authorized. Limits count requests
    and response bytes. API-key mode also caps output tokens. The ChatGPT-plan
    API does not accept an output-token cap; neither mode is a billing cap.
    """

    def __init__(self, api_key: str, model: str, *, max_requests: int = 4,
                 max_output_tokens: int = 1024, timeout: float = 30,
                 max_response_bytes: int = 8 * 1024 * 1024,
                 transport: Callable[[UpstreamRequest], UpstreamResponse] | None = None,
                 max_request_bytes: int = 2 * 1024 * 1024,
                 max_session_seconds: float = 300,
                 header_timeout: float = 5, body_timeout: float = 5,
                 max_clients: int = 16, allow_local_tools: bool = False,
                 auth_mode: str = "api_key", diagnostic_capture: bool = False):
        if not isinstance(api_key, str) or not api_key.strip() or "\r" in api_key or "\n" in api_key:
            raise ValueError("a nonempty API key is required")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("a model is required")
        integers = (max_requests, max_output_tokens, max_response_bytes, max_request_bytes, max_clients)
        durations = (timeout, max_session_seconds, header_timeout, body_timeout)
        if any(type(v) is not int or v <= 0 for v in integers):
            raise ValueError("integer limits must be positive")
        if any(not isinstance(v, (int, float)) or isinstance(v, bool)
               or not math.isfinite(v) or v <= 0 for v in durations):
            raise ValueError("time limits must be finite and positive")
        if max_request_bytes > 2 * 1024 * 1024:
            raise ValueError("request limit cannot exceed 2 MiB")
        if type(allow_local_tools) is not bool:
            raise ValueError("allow_local_tools must be a boolean")
        if type(diagnostic_capture) is not bool:
            raise ValueError("diagnostic_capture must be a boolean")
        if auth_mode not in ("api_key", "chatgpt_plan"):
            raise ValueError("unsupported authentication mode")
        if auth_mode == "chatgpt_plan" and allow_local_tools:
            raise ValueError("ChatGPT-plan relay currently requires tools disabled")
        output_limit = max_output_tokens if auth_mode == "api_key" else None
        self._config = _Config(model, max_requests, output_limit, float(timeout),
                               max_response_bytes, max_request_bytes, float(max_session_seconds),
                               float(header_timeout), float(body_timeout), max_clients,
                               allow_local_tools, auth_mode, diagnostic_capture)
        self._api_key = api_key
        self._token = secrets.token_urlsafe(32)
        self._transport = transport or _transport
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._server = None
        self._thread = None
        self._started_at = None
        self._closed = False
        self._forwarded = 0
        self._completed = 0
        self._response_bytes = 0
        self._errors = Counter()
        self._connections = set()
        self._responses = {}
        self._aborters = set()
        self._stop_event = threading.Event()
        self._workers = set()
        self._cleanup_workers = set()
        self._diagnostic = None

    @property
    def token(self) -> str:
        return self._token

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("broker has not started")
        return self._server.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def start(self):
        with self._lock:
            if self._closed:
                raise RuntimeError("a closed broker cannot restart")
            if self._server is not None:
                return self
            self._server = _Server(("127.0.0.1", 0), _Handler)
            self._server.broker = self
            self._started_at = time.monotonic()
            self._thread = threading.Thread(target=self._server.serve_forever,
                                            kwargs={"poll_interval": 0.05}, daemon=True)
            self._thread.start()
        return self

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _session_remaining(self):
        if self._started_at is None:
            return 0.0
        return max(0.0, self._config.max_session_seconds - (time.monotonic() - self._started_at))

    def _register_connection(self, connection):
        with self._lock:
            if self._closed or len(self._connections) >= self._config.max_clients:
                self._errors["connection_limit"] += 1
                return False
            self._connections.add(connection)
            return True

    def _unregister_connection(self, connection):
        with self._lock:
            self._connections.discard(connection)

    def _register_worker(self, worker):
        with self._condition:
            self._workers.add(worker)

    def _unregister_worker(self, worker):
        with self._condition:
            self._workers.discard(worker)
            self._condition.notify_all()

    def _close_response_async(self, response):
        def cleanup():
            try:
                response.close()
            except Exception:
                self._error("upstream_close_error")
            finally:
                with self._condition:
                    self._cleanup_workers.discard(threading.current_thread())
                    self._condition.notify_all()
        worker = threading.Thread(target=cleanup, daemon=True)
        with self._condition:
            self._cleanup_workers.add(worker)
        worker.start()

    def _register_response(self, response):
        with self._lock:
            if self._closed:
                return False
            self._responses[id(response)] = response
            return True

    def _unregister_response(self, response):
        with self._lock:
            self._responses.pop(id(response), None)

    def _register_abort(self, abort):
        with self._lock:
            if self._closed:
                return False
            self._aborters.add(abort)
            return True

    def _unregister_abort(self, abort):
        with self._lock:
            self._aborters.discard(abort)

    def _reserve(self):
        with self._lock:
            if self._closed:
                return False, "session_closed"
            if self._session_remaining() <= 0:
                return False, "session_expired"
            if self._forwarded >= self._config.max_requests:
                return False, "request_limit"
            self._forwarded += 1
            return True, None

    def _prepare(self, payload):
        config = self._config
        if not isinstance(payload, dict) or payload.keys() - _FIELDS:
            raise ValueError("unsupported request fields")
        if payload.get("model") != config.model:
            raise ValueError("model mismatch")
        if not isinstance(payload.get("input"), (str, list)):
            raise ValueError("text input required")
        if "stream" in payload and type(payload["stream"]) is not bool:
            raise ValueError("invalid stream flag")
        if "max_output_tokens" in payload and (
                type(payload["max_output_tokens"]) is not int or payload["max_output_tokens"] < 1):
            raise ValueError("invalid token limit")
        tools = payload.get("tools", [])
        if not isinstance(tools, list) or any(
                not isinstance(tool, dict) or tool.get("type") not in ("function", "custom")
                for tool in tools):
            raise ValueError("only local tools supported")
        if "tool_choice" in payload and not _tool_choice(payload["tool_choice"]):
            raise ValueError("hosted tool choice unsupported")
        if payload.get("service_tier", "auto") not in ("auto", "default"):
            raise ValueError("service tier unsupported")
        _text_only(payload)
        if config.auth_mode == "chatgpt_plan" and isinstance(payload["input"], list):
            payload["input"] = [item for item in payload["input"]
                                if not _disabled_plan_tool_declaration(item)]
        _inline_input(payload["input"], config.allow_local_tools)
        payload.pop("client_metadata", None)
        if config.auth_mode == "chatgpt_plan":
            if isinstance(payload["input"], str):
                payload["input"] = [{"role": "user", "content": [
                    {"type": "input_text", "text": payload["input"]}]}]
            if any(item.get("role") == "system" for item in payload["input"]):
                raise ValueError("ChatGPT-plan messages cannot use the system role")
            for name in _PLAN_UNSUPPORTED_FIELDS:
                payload.pop(name, None)
            payload["stream"] = True
        else:
            payload["max_output_tokens"] = min(payload.get("max_output_tokens", config.max_output_tokens),
                                               config.max_output_tokens)
        payload["store"] = False
        payload["service_tier"] = "default"
        if not config.allow_local_tools:
            payload["tools"] = []
            payload["tool_choice"] = "none"
            payload["parallel_tool_calls"] = False
        return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")

    def _error(self, error):
        with self._lock:
            self._errors[error] += 1

    def _capture_diagnostic(self, status, headers, body):
        """Record a sanitized, bounded upstream sample for protocol diagnosis.

        Captured only when ``diagnostic_capture`` is on, and only on the first
        mismatch. The relay still fails closed: this never reaches the child and
        never counts as a completed turn. Header VALUES are dropped except a
        fixed non-sensitive allowlist, so cookies/authorization are never stored.
        """
        safe = {"content-type", "content-encoding", "content-length",
                "transfer-encoding", "connection", "date", "server", "vary"}
        snippet = bytes(body[:2048])
        text = snippet.decode("utf-8", "replace")
        text = "".join(ch if ch in "\t\n\r" or ch >= " " else "�" for ch in text)
        names = sorted({str(k).lower() for k in headers})
        values = {}
        for key in headers:
            low = str(key).lower()
            if low in safe:
                values[low] = str(headers[key])
        with self._lock:
            if self._diagnostic is not None:
                return
            self._diagnostic = {
                "upstream_status": status,
                "header_names": names,
                "safe_header_values": values,
                "body_prefix": text,
                "body_prefix_bytes": len(snippet),
                "body_truncated": len(body) > len(snippet),
            }

    def _complete(self, byte_count):
        with self._lock:
            self._completed += 1
            self._response_bytes += byte_count

    def report(self) -> dict:
        with self._lock:
            return {
                "status": ("closing" if self._workers or self._cleanup_workers else "closed") if self._closed else (
                    "not_started" if self._server is None else (
                        "expired" if self._session_remaining() <= 0 else "running")),
                "forwarded_requests": self._forwarded,
                "completed_requests": self._completed,
                "max_requests": self._config.max_requests,
                "auth_mode": self._config.auth_mode,
                "max_output_tokens": self._config.max_output_tokens,
                "tool_mode": "local" if self._config.allow_local_tools else "disabled",
                "active_handlers": len(self._workers),
                "pending_cleanup": len(self._cleanup_workers),
                "response_bytes": self._response_bytes,
                "errors": dict(sorted(self._errors.items())),
                "upstream_diagnostic": self._diagnostic,
            }

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()
            connections = list(self._connections)
            responses = list(self._responses.values())
            aborters = list(self._aborters)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for abort in aborters:
            try:
                abort()
            except Exception:
                self._error("upstream_close_error")
        for response in responses:
            self._close_response_async(response)
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
        deadline = time.monotonic() + 2
        with self._condition:
            while self._workers or self._cleanup_workers:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._condition.wait(timeout=remaining)
        self._api_key = ""
