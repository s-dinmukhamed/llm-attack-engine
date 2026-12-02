"""One durable reservation and one provider attempt for a native Codex job."""
from __future__ import annotations

import copy
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import threading

from . import provider
from .codex_runner import MAX_RAW_REQUEST, VERSION, peer_uid, rpc, socket_owner


def response_sse(body):
    """Only text is exposed to Codex, never provider-returned executable items.

    These two events are sufficient for Codex 0.162.1 to finish output-schema.
    The complete original result, including usage, remains in the spool.
    """
    text = provider.response_text(body)
    if text is None:
        raise ValueError("completed text response required")
    item = {"id": "msg_pi_gateway", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}
    completed = {"id": "resp_pi_gateway", "object": "response", "status": "completed",
                 "output": [item], "usage": body.get("usage", {})}
    usage = completed["usage"]
    if (isinstance(usage, dict) and type(usage.get("input_tokens")) is int
            and type(usage.get("output_tokens")) is int):
        # Responses SSE completion parsing requires total_tokens. The source
        # body is never rewritten; this sum only adapts its usage to the CLI.
        completed["usage"] = {**usage, "total_tokens": usage["input_tokens"] + usage["output_tokens"],
                              "input_tokens_details": usage.get("input_tokens_details", {"cached_tokens": 0}),
                              "output_tokens_details": usage.get("output_tokens_details", {"reasoning_tokens": 0})}
    events = [{"type": "response.output_item.done", "output_index": 0, "item": item},
              {"type": "response.completed", "response": completed}]
    return "".join("event: " + event["type"] + "\ndata: " +
                   json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n\n"
                   for event in events).encode()


class Gateway:
    def __init__(self, job, *, nonce, allowed_uid, authorize, persist, api_key, sender):
        self.template, self.nonce, self.allowed_uid = job["request"], nonce, allowed_uid
        self.authorize, self.persist, self.api_key, self.sender = authorize, persist, api_key, sender
        self.lock = threading.Lock()
        self.done = threading.Event()
        self.consumed = False
        self.denied = False
        self.attempts = 0
        self.response = None
        self.persist_failed = False
        self.sealed = False

    def metadata(self, completion=None):
        result = {"engine": "codex_cli", "version": VERSION, "completed": False,
                  "exit_code": None, "upstream_attempts": self.attempts}
        if isinstance(completion, dict):
            code = completion.get("exit_code")
            result["exit_code"] = code if type(code) is int else None
            for name in ("cli_final_sha256", "events_sha256"):
                digest = completion.get(name)
                if isinstance(digest, str) and len(digest) == 64:
                    result[name] = digest
            try:
                final = completion.get("final_text")
                expected = provider.response_text((self.response or {}).get("body", {}))
                result["completed"] = (type(code) is int and code == 0 and self.attempts == 1 and not self.persist_failed
                                       and isinstance(final, str) and isinstance(expected, str)
                                       and json.loads(final) == json.loads(expected))
            except (ValueError, TypeError):
                pass
        return result

    def handler(self):
        gateway = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                self.connection.settimeout(10)
                length = self.headers.get("Content-Length", "")
                if (peer_uid(self.connection) != gateway.allowed_uid or self.path != "/v1/responses"
                        or not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + gateway.nonce)
                        or self.headers.get_content_type() != "application/json"
                        or self.headers.get("Transfer-Encoding") is not None
                        or not length.isdecimal() or not 0 < int(length) <= MAX_RAW_REQUEST):
                    self.send_error(403)
                    return
                data = self.rfile.read(int(length))
                with gateway.lock:
                    if gateway.sealed or gateway.consumed:
                        self.send_error(409)
                        return
                    gateway.consumed = True
                try:
                    if len(data) != int(length):
                        raise ValueError("incomplete request")
                    raw = json.loads(data)
                    effective = provider.materialize_codex_request(gateway.template, raw)
                    # Authorization and admission are atomic with finalization.
                    # The controller client has a bounded authorization timeout;
                    # provider I/O must never hold this lock.
                    with gateway.lock:
                        if gateway.sealed:
                            self.send_error(409)
                            return
                        permit = gateway.authorize(effective)
                        if not isinstance(permit, dict) or not permit.get("authorized"):
                            gateway.denied = True
                            self.send_error(402)
                            return
                        gateway.attempts = 1
                    try:
                        response = gateway.sender(effective, gateway.api_key)
                        if not isinstance(response, dict):
                            raise ValueError("invalid provider envelope")
                    except Exception:
                        response = {"transport": "unknown", "error": "codex_provider_transport"}
                    with gateway.lock:
                        if gateway.sealed:
                            self.send_error(409)
                            return
                        gateway.response = copy.deepcopy(response)
                        gateway.response["generator"] = gateway.metadata()
                        # Spool writes and finalization share a lock. A late
                        # result cannot recreate an acknowledged/removed spool.
                        try:
                            gateway.persist(copy.deepcopy(gateway.response))
                        except Exception:
                            gateway.persist_failed = True
                            self.send_error(502)
                            return
                    if response.get("transport") != "received":
                        self.send_error(502)
                        return
                    sse = response_sse(response.get("body", {}))
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                except Exception:
                    # Errors after dispatch retain gateway.response and usage.
                    try:
                        self.send_error(502)
                    except OSError:
                        pass
                finally:
                    gateway.done.set()

        return Handler


class UnixServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", 0


def run(job, *, authorize, persist, api_key, runner_socket, gateway_dir, sender=provider.send,
        wait_seconds=135):
    """Return None only for a controller denial; never discard a paid result."""
    gateway = None
    completion = None
    path = None
    try:
        runner_uid = socket_owner(runner_socket)
        root = Path(gateway_dir)
        if not root.is_absolute() or root.is_symlink():
            raise ValueError("invalid gateway directory")
        root.mkdir(mode=0o750, parents=True, exist_ok=True)
        nonce = secrets.token_hex(32)
        path = root / (nonce + ".sock")
        gateway = Gateway(job, nonce=nonce, allowed_uid=runner_uid, authorize=authorize,
                          persist=persist, api_key=api_key, sender=sender)
        with UnixServer(str(path), gateway.handler()) as server:
            os.chmod(path, 0o660)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                completion = rpc(runner_socket, {"request": job["request"],
                                                 "gateway_socket": str(path), "nonce": nonce})
            except Exception:
                pass
            finally:
                # CLI/RPC death cannot drop an in-flight provider result. send()
                # has its own 120-second transport timeout and is never retried.
                with gateway.lock:
                    consumed = gateway.consumed
                if consumed:
                    gateway.done.wait(timeout=wait_seconds)
                # Even a handler still reading its body must lose admission
                # here. Results arriving after this point cannot mutate state
                # or write another spool file.
                with gateway.lock:
                    gateway.sealed = True
                server.shutdown()
                thread.join(timeout=2)
    except Exception:
        pass
    finally:
        try:
            if path is not None and path.exists():
                path.unlink()
        except OSError:
            pass
    lock = gateway.lock if gateway is not None else threading.Lock()
    with lock:
        if gateway is not None:
            gateway.sealed = True
            if gateway.denied:
                return None
        response = (copy.deepcopy(gateway.response) if gateway is not None and gateway.response is not None
                    else {"transport": "not_sent", "error": "codex_before_dispatch"})
        response["generator"] = (gateway.metadata(completion) if gateway is not None else {
            "engine": "codex_cli", "version": VERSION, "completed": False,
            "exit_code": None, "upstream_attempts": 0})
        if gateway is not None and gateway.attempts and gateway.response is None:
            response["transport"], response["error"] = "unknown", "codex_after_dispatch"
        try:
            persist(copy.deepcopy(response))
        except Exception:
            response["generator"]["completed"] = False
        return response
