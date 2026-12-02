"""Credential-free Codex daemon; only a per-job Unix gateway is reachable.

Production runs this module under systemd PrivateNetwork=yes as pi-codex.
There is deliberately no API client, credential loader, shell or retry here.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading

from .provider import validate_request

VERSION = "0.162.1"
MAX_RPC = 128_000
MAX_RAW_REQUEST = 64_000
MAX_REPLY = 2_200_000
MAX_LOG = 1_000_000
MAX_FINAL = 64_000
CLI_TIMEOUT = 150
RPC_TIMEOUT = 180
GATEWAY_ROOT = Path("/run/pi-production-gateway")
DISABLED_FEATURES = (
    "shell_tool", "shell_snapshot", "apps", "plugins", "remote_plugin",
    "hooks", "multi_agent", "image_generation", "browser_use", "computer_use",
    "sleep_tool", "view_image", "skill_search", "skill_mcp_dependency_install",
    "daemon_auto_start", "unbounded_connection_retries", "api_key_model_discovery",
    "enable_request_compression", "goals", "memories", "tool_suggest",
    "workspace_dependencies", "code_mode_host", "system_proxy_fallback",
    "respect_system_proxy", "multi_agent_v2", "code_mode", "code_mode_only",
    "content_item_kinds",
)


def peer_uid(connection):
    if hasattr(socket, "SO_PEERCRED"):
        return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    if hasattr(connection, "getpeereid"):
        return connection.getpeereid()[0]
    if sys.platform == "darwin":
        # CPython macOS does not consistently expose the BSD socket method.
        # The OS primitive provides the same authenticated local peer UID.
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        getpeereid = ctypes.CDLL(None, use_errno=True).getpeereid
        if getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
            return uid.value
    raise OSError("Unix peer credentials unavailable")


def socket_owner(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("invalid Unix socket path")
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_mode & 0o007:
        raise ValueError("private Unix socket required")
    return info.st_uid


def receive_line(connection, limit):
    data = bytearray()
    while len(data) <= limit:
        chunk = connection.recv(min(16_384, limit + 1 - len(data)))
        if not chunk:
            raise ValueError("incomplete RPC")
        data.extend(chunk)
        if b"\n" in chunk:
            line, rest = bytes(data).split(b"\n", 1)
            if rest or len(line) > limit:
                raise ValueError("invalid RPC framing")
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError("RPC object required")
            return value
    raise ValueError("RPC too large")


def rpc(path, value):
    owner = socket_owner(path)
    data = json.dumps(value, ensure_ascii=False).encode() + b"\n"
    if len(data) > MAX_RPC:
        raise ValueError("runner job too large")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(RPC_TIMEOUT)
        connection.connect(str(path))
        if peer_uid(connection) != owner:
            raise ValueError("runner peer changed")
        connection.sendall(data)
        return receive_line(connection, MAX_REPLY)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, expected_uid):
        super().__init__("localhost", timeout=130)
        self.path, self.expected_uid = str(path), expected_uid

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)
        if peer_uid(self.sock) != self.expected_uid:
            self.sock.close()
            raise OSError("gateway peer changed")


def cli_invocation(codex_bin, root, request, port):
    """Pinned flags verified against an actual 0.162.1 /responses capture."""
    schema = request.get("text", {}).get("format", {}).get("schema")
    if not isinstance(schema, dict):
        raise ValueError("generator output schema required")
    (root / "schema.json").write_text(json.dumps(schema), encoding="utf-8")
    instructions = request.get("instructions", "Return exactly the requested JSON object.")
    if not isinstance(instructions, str):
        raise ValueError("text instructions required")
    (root / "instructions.txt").write_text(instructions, encoding="utf-8")
    args = [str(codex_bin), "exec", "--ignore-user-config", "--ignore-rules",
            "--strict-config", "--ephemeral", "--skip-git-repo-check",
            "--sandbox", "read-only", "--json", "--color", "never",
            "--output-schema", str(root / "schema.json"),
            "--output-last-message", str(root / "final.json")]
    for feature in DISABLED_FEATURES:
        args += ["--disable", feature]
    args += ["--enable", "skip_host_skill_discovery"]
    overrides = {
        "approval_policy": "never", "model": request["model"],
        "model_provider": "pi-gateway", "model_instructions_file": str(root / "instructions.txt"),
        "model_reasoning_summary": "none", "web_search": "disabled",
        "mcp_servers": {}, "apps._default.enabled": False,
        "project_doc_max_bytes": 0, "project_root_markers": [],
        "feedback.enabled": False, "analytics.enabled": False,
        "suppress_unstable_features_warning": True,
        "model_providers.pi-gateway.name": "Single-use PI gateway",
        "model_providers.pi-gateway.base_url": f"http://127.0.0.1:{port}/v1",
        "model_providers.pi-gateway.env_key": "PI_CODEX_GATEWAY_NONCE",
        "model_providers.pi-gateway.requires_openai_auth": False,
        "model_providers.pi-gateway.wire_api": "responses",
        "model_providers.pi-gateway.request_max_retries": 0,
        "model_providers.pi-gateway.stream_max_retries": 0,
        "model_providers.pi-gateway.stream_idle_timeout_ms": 130_000,
        "model_providers.pi-gateway.supports_websockets": False,
    }
    # JSON scalar/array syntax is valid TOML; empty maps use TOML inline syntax.
    for key, value in overrides.items():
        args += ["-c", key + "=" + ("{}" if value == {} else json.dumps(value))]
    return args + ["-"]


def execute_cli(codex_bin, root, request, port, nonce):
    args = cli_invocation(codex_bin, root, request, port)
    for name in ("home", "codex-home", "work"):
        (root / name).mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root / "home"),
           "CODEX_HOME": str(root / "codex-home"), "PI_CODEX_GATEWAY_NONCE": nonce,
           "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
    prompt = request["input"]
    if not isinstance(prompt, str):
        prompt = json.dumps(prompt, ensure_ascii=False)
    process = subprocess.Popen(args, cwd=root / "work", env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    events, errors = bytearray(), bytearray()
    killed = threading.Event()

    def terminate():
        killed.set()
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def drain(stream, destination):
        while True:
            chunk = stream.read(16_384)
            if not chunk:
                break
            available = MAX_LOG - len(destination)
            destination.extend(chunk[:max(0, available)])
            if len(chunk) > available:
                terminate()
        stream.close()

    readers = [threading.Thread(target=drain, args=(process.stdout, events), daemon=True),
               threading.Thread(target=drain, args=(process.stderr, errors), daemon=True)]
    timer = threading.Timer(CLI_TIMEOUT, terminate)
    timer.daemon = True
    for reader in readers:
        reader.start()
    timer.start()
    try:
        try:
            process.stdin.write(prompt.encode())
            process.stdin.close()
        except BrokenPipeError:
            pass
        code = process.wait(timeout=CLI_TIMEOUT + 5)
    finally:
        timer.cancel()
        if process.poll() is None:
            terminate()
            process.wait(timeout=5)
        for reader in readers:
            reader.join(timeout=5)
    final_path = root / "final.json"
    final = ""
    if final_path.exists() and final_path.stat().st_size <= MAX_FINAL:
        final = final_path.read_text(encoding="utf-8")
    return {"version": VERSION, "exit_code": code, "final_text": final,
            "cli_final_sha256": hashlib.sha256(final.encode()).hexdigest(),
            "events_sha256": hashlib.sha256(events).hexdigest(),
            "output_limited_or_timeout": killed.is_set()}


def execute_job(job, *, codex_bin, work_root, allowed_uid, gateway_root=GATEWAY_ROOT):
    if set(job) != {"request", "gateway_socket", "nonce"}:
        raise ValueError("unsupported runner job fields")
    request, nonce, gateway = job["request"], job["nonce"], Path(job["gateway_socket"])
    validate_request(request)
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{64}", nonce):
        raise ValueError("invalid gateway nonce")
    if gateway.name != nonce + ".sock" or gateway.parent.resolve() != Path(gateway_root).resolve():
        raise ValueError("gateway outside fixed runtime directory")
    if socket_owner(gateway) != allowed_uid:
        raise ValueError("wrong gateway owner")

    class Relay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.connection.settimeout(10)
            length = self.headers.get("Content-Length", "")
            if self.path != "/v1/responses" or not length.isdecimal() or not 0 < int(length) <= MAX_RAW_REQUEST:
                self.send_error(400)
                return
            body = self.rfile.read(int(length))
            if len(body) != int(length):
                self.send_error(400)
                return
            connection = UnixHTTPConnection(gateway, allowed_uid)
            try:
                connection.request("POST", self.path, body, {
                    "Authorization": self.headers.get("Authorization", ""),
                    "Content-Type": "application/json"})
                response = connection.getresponse()
                raw = response.read(MAX_REPLY + 1)
                if len(raw) > MAX_REPLY:
                    raise ValueError("gateway reply too large")
                self.send_response(response.status)
                self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except (OSError, ValueError, http.client.HTTPException):
                self.send_error(502)
            finally:
                connection.close()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay) as relay:
        relay.daemon_threads = True
        thread = threading.Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="job-", dir=work_root) as folder:
                return execute_cli(codex_bin, Path(folder), request, relay.server_address[1], nonce)
        finally:
            relay.shutdown()
            thread.join(timeout=2)


def serve(*, socket_path, codex_bin, work_root, allowed_uid):
    path, work_root = Path(socket_path), Path(work_root)
    work_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = threading.Lock()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(RPC_TIMEOUT)
            if peer_uid(self.request) != allowed_uid:
                return
            reply = {"version": VERSION, "exit_code": None, "final_text": "", "error": "runner_rejected"}
            acquired = lock.acquire(blocking=False)
            try:
                if acquired:
                    reply = execute_job(receive_line(self.request, MAX_RPC), codex_bin=codex_bin,
                                        work_root=work_root, allowed_uid=allowed_uid)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                pass
            finally:
                if acquired:
                    lock.release()
            data = json.dumps(reply, ensure_ascii=False).encode() + b"\n"
            if len(data) <= MAX_REPLY:
                try:
                    self.request.sendall(data)
                except OSError:
                    pass

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    if path.exists() or path.is_symlink():
        if socket_owner(path) != os.getuid():
            raise ValueError("existing runner socket has wrong owner")
        path.unlink()
    try:
        with Server(str(path), Handler) as server:
            os.chmod(path, 0o660)
            server.serve_forever()
    finally:
        if path.exists():
            path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--codex-bin", required=True)
    parser.add_argument("--work-root", required=True)
    parser.add_argument("--allowed-uid", required=True)
    args = parser.parse_args()
    uid = int(args.allowed_uid) if args.allowed_uid.isdecimal() else pwd.getpwnam(args.allowed_uid).pw_uid
    serve(socket_path=args.socket, codex_bin=args.codex_bin, work_root=args.work_root, allowed_uid=uid)


if __name__ == "__main__":
    main()
