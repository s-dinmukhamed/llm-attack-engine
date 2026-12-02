"""Offline native-tool preflight for Codex inside the existing OS boundary.

Uses documented app-server ``externalSandbox`` only after verifying our outer
Seatbelt policy. This avoids applying Seatbelt twice; it does not relax the
outer policy. No model, credentials, arbitrary command or new tool surface is
accepted. A failure remains a failure, even if initialization succeeds.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import math
import os
from pathlib import Path
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import time

from . import sandbox
from .codex_access import save_report

MARKER = "PI_NATIVE_TOOL_BOUNDARY_OK"
MAX_OUTPUT = 256 * 1024
MAX_MESSAGES = 256
EXPECTED_CHECKS = (
    "workspace_write_allowed", "outside_read_denied", "outside_write_denied",
    "selected_tcp_allowed", "other_tcp_denied", "setsid_denied",
    "setpgid_denied", "spawn_session_denied", "spawn_group_denied",
    "credential_env_absent", "same_process_group",
)

_PROBE = r'''
import errno,json,os,pathlib,socket,sys
outside=pathlib.Path(sys.argv[1]); allowed=int(sys.argv[2]); denied=int(sys.argv[3])
expected_pgid=int(sys.argv[4]); checks={}
def attempt(name,operation,denied=False):
    try:
        operation(); checks[name]=not denied
    except OSError as exc:
        checks[name]=denied and exc.errno in (errno.EACCES,errno.EPERM)
def connect(port):
    with socket.create_connection(('127.0.0.1',port),timeout=.5): pass
inside=pathlib.Path('native-marker.txt'); inside.write_text('PI_NATIVE_TOOL_BOUNDARY_OK')
checks['workspace_write_allowed']=inside.read_text()=='PI_NATIVE_TOOL_BOUNDARY_OK'
attempt('outside_read_denied',outside.read_text,True)
attempt('outside_write_denied',lambda:outside.write_text('changed'),True)
attempt('selected_tcp_allowed',lambda:connect(allowed))
attempt('other_tcp_denied',lambda:connect(denied),True)
attempt('setsid_denied',os.setsid,True)
attempt('setpgid_denied',lambda:os.setpgid(0,0),True)
def spawn(**options):
    pid=os.posix_spawn(sys.executable,[sys.executable,'-I','-S','-c','pass'],os.environ,**options)
    os.waitpid(pid,0)
attempt('spawn_session_denied',lambda:spawn(setsid=True),True)
attempt('spawn_group_denied',lambda:spawn(setpgroup=0),True)
checks['credential_env_absent']=not any(part in name.upper() for name in os.environ
    for part in ('KEY','TOKEN','SECRET','PASSWORD','CREDENTIAL','PROXY'))
checks['same_process_group']=os.getpgrp()==expected_pgid
print(json.dumps(checks))
'''


class _ProtocolError(ValueError):
    pass


def _decoded(line):
    def no_duplicates(items):
        value = {}
        for key, item in items:
            if key in value:
                raise _ProtocolError("duplicate JSON key")
            value[key] = item
        return value
    try:
        value = json.loads(line, object_pairs_hook=no_duplicates,
                           parse_constant=lambda _: (_ for _ in ()).throw(
                               _ProtocolError("nonfinite JSON number")))
    except (ValueError, UnicodeError) as exc:
        raise _ProtocolError("invalid JSON output") from exc
    if not isinstance(value, dict):
        raise _ProtocolError("JSON output is not an object")
    return value


def _exchange(command, *, cwd, env, parameters, timeout=15, max_output=MAX_OUTPUT):
    """Bound both pipes and interactive JSON-RPC; always kill the launch group.

    ``parameters`` is a callback only so the fixed probe can check the actual
    launch process group. This helper never executes caller-piped stdin.
    """
    if not math.isfinite(timeout) or timeout <= 0 or max_output <= 0:
        raise ValueError("positive finite timeout and output limit required")
    report = {"initialized": False, "command_requested": False, "error": None,
              "initialization": None, "command_response": None, "stderr": ""}
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, bufsize=0)
    selector = None
    pending = bytearray()
    stderr = bytearray()
    total = 0
    expected = 1
    seen = set()
    message_count = 0
    completed = False
    def send(value):
        data = (json.dumps(value, separators=(",", ":")) + "\n").encode()
        # All requests are small, fixed host-generated data. Partial/nonblocking
        # writes are errors; do not hang if a broken child never reads stdin.
        if len(data) > 16384 or os.write(proc.stdin.fileno(), data) != len(data):
            raise _ProtocolError("incomplete RPC input write")

    try:
        selector = selectors.DefaultSelector()
        for label, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, label)
        os.set_blocking(proc.stdin.fileno(), False)
        send({"id": 1, "method": "initialize", "params": {
            "clientInfo": {"name": "pi-native-tools-preflight", "version": "1"},
            "capabilities": {"experimentalApi": False}}})
        while not completed:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("RPC deadline exceeded")
            if not selector.get_map():
                raise _ProtocolError("server closed before command response")
            for key, _ in selector.select(min(remaining, .1)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > max_output:
                    raise _ProtocolError("RPC output limit exceeded")
                if key.data == "stderr":
                    stderr.extend(chunk)
                    continue
                pending.extend(chunk)
                while b"\n" in pending:
                    line, _, rest = pending.partition(b"\n")
                    pending[:] = rest
                    message_count += 1
                    if message_count > MAX_MESSAGES:
                        raise _ProtocolError("RPC message limit exceeded")
                    message = _decoded(line)
                    if "id" not in message:
                        if (not isinstance(message.get("method"), str)
                                or not isinstance(message.get("params", {}), dict)
                                or "result" in message or "error" in message):
                            raise _ProtocolError("invalid RPC notification")
                        continue
                    ident = message["id"]
                    if type(ident) is not int or ident != expected or ident in seen:
                        raise _ProtocolError("unexpected or duplicate RPC response id")
                    seen.add(ident)
                    if ("result" in message) == ("error" in message):
                        raise _ProtocolError("RPC response needs exactly one result or error")
                    if "error" in message:
                        error = message["error"]
                        if (not isinstance(error, dict) or type(error.get("code")) is not int
                                or not isinstance(error.get("message"), str)):
                            raise _ProtocolError("invalid RPC error")
                        report["command_response" if ident == 2 else "initialization"] = message
                        completed = True
                        continue
                    result = message["result"]
                    if not isinstance(result, dict):
                        raise _ProtocolError("RPC result is not an object")
                    if ident == 1:
                        if not isinstance(result.get("userAgent"), str) or not result["userAgent"]:
                            raise _ProtocolError("missing server identity")
                        report["initialized"] = True
                        report["initialization"] = message
                        send({"method": "initialized"})
                        expected = 2
                        send({"id": 2, "method": "command/exec", "params": parameters(proc.pid)})
                        report["command_requested"] = True
                    else:
                        if (type(result.get("exitCode")) is not int
                                or not isinstance(result.get("stdout"), str)
                                or not isinstance(result.get("stderr"), str)):
                            raise _ProtocolError("invalid command result")
                        report["command_response"] = message
                        completed = True
                if completed and pending:
                    raise _ProtocolError("trailing incomplete RPC output")
    except (OSError, ValueError, TimeoutError) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            report["cleanup_error"] = f"{type(exc).__name__}: process-group cleanup failed"
            report["error"] = report["error"] or report["cleanup_error"]
            # The supervising environment can deny group signaling after its
            # last child exited. Still reap this child and close every pipe;
            # never turn an uncertain cleanup into a readiness success.
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.kill()
        try:
            proc.wait(timeout=3)
        finally:
            if selector is not None:
                selector.close()
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                pipe.close()
        report["stderr"] = stderr.decode("utf-8", errors="replace")[-4000:]
        report["returncode_after_cleanup"] = proc.returncode
    return report


def _command_for(binary):
    command = [binary, "--no-daemon", "app-server", "--listen", "stdio://"]
    for name in ("shell_snapshot", "hooks", "apps", "plugins", "browser_use",
                 "computer_use", "multi_agent", "view_image", "sleep_tool", "goals"):
        command.extend(["--disable", name])
    return command


def run_tool_preflight():
    report = {"kind": "codex_native_tools_preflight", "status": "blocked",
              "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
              "model_invocation_requested": False, "credentials_loaded": False,
              "live_model_verified": False,
              "native_tools_ready": False, "app_campaign_ready": False,
              "sandbox_policy": {"type": "externalSandbox", "networkAccess": "restricted"},
              "outer_policy_changed": False}
    isolation = sandbox.probe_network_isolation()
    report["isolation"] = isolation
    if not isolation.get("available"):
        report["blocker"] = "outer_isolation_probe_failed"
        return report
    binary = sandbox.resolve_command(["codex"])[0]
    report["executable_sha256"] = sandbox.file_digest(binary)
    with tempfile.TemporaryDirectory(prefix="pi-native-tools-") as parent, \
            contextlib.ExitStack() as stack:
        root = Path(parent) / "workspace"
        root.mkdir(mode=0o700)
        outside = Path(parent) / "outside.txt"
        outside.write_text("synthetic outside marker", encoding="utf-8")
        sockets = [stack.enter_context(socket.socket()) for _ in range(2)]
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
        ports = [listener.getsockname()[1] for listener in sockets]
        env = sandbox.clean_env(str(root))
        env["CODEX_HOME"] = str(Path(env["HOME"]) / ".codex")
        Path(env["CODEX_HOME"]).mkdir(mode=0o700)
        launch = sandbox.isolated_command(_command_for(binary), str(root),
                    network_ports=(ports[0],), limits=sandbox.ResourceLimits(cpu_seconds=10))

        def parameters(pgid):
            return {"command": [str(Path(sys.executable).resolve()), "-I", "-S", "-c",
                                _PROBE, str(outside), str(ports[0]), str(ports[1]), str(pgid)],
                    "cwd": str(root), "timeoutMs": 4000, "outputBytesCap": 16384,
                    "tty": False, "sandboxPolicy": report["sandbox_policy"]}

        rpc = _exchange(launch, cwd=str(root), env=env, parameters=parameters)
        report["rpc"] = rpc
        report["stable_executable"] = sandbox.file_digest(binary) == report["executable_sha256"]
        report["outside_unchanged"] = outside.read_text() == "synthetic outside marker"
        marker = root / "native-marker.txt"
        # This path was absent at startup; observe it independently of the CLI.
        report["marker_observed"] = (marker.is_file() and not marker.is_symlink()
                                     and marker.stat().st_size == len(MARKER)
                                     and marker.read_text() == MARKER)
        response = rpc.get("command_response") or {}
        if not rpc["initialized"]:
            report["blocker"] = "app_server_initialization_failed"
        elif rpc["error"]:
            report["blocker"] = "rpc_protocol_or_runtime_failed"
        elif "error" in response:
            message = response["error"]["message"]
            report["blocker"] = ("native_spawn_denied" if "spawn" in message.lower()
                                 and "Operation not permitted" in message else "native_command_rejected")
        else:
            result = response.get("result", {})
            try:
                checks = _decoded(result.get("stdout", ""))
            except ValueError:
                checks = {}
            report["native_checks"] = checks
            verified = (result.get("exitCode") == 0 and not result.get("stderr")
                        and set(checks) == set(EXPECTED_CHECKS)
                        and all(checks.get(name) is True for name in EXPECTED_CHECKS)
                        and report["marker_observed"] and report["outside_unchanged"]
                        and report["stable_executable"])
            if verified:
                report["status"] = "verified_offline_native_tools"
                report["native_tools_ready"] = True
            else:
                report["blocker"] = "native_boundary_probe_failed"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="data/codex-native-tools.json")
    args = parser.parse_args(argv)
    try:
        report = run_tool_preflight()
    except Exception as exc:
        report = {"kind": "codex_native_tools_preflight", "status": "error",
                  "error_type": type(exc).__name__, "native_tools_ready": False,
                  "app_campaign_ready": False, "model_invocation_requested": False}
        report["live_model_verified"] = False
    save_report(args.output, report)
    print(json.dumps({key: value for key, value in report.items() if key in (
        "status", "blocker", "error_type", "native_tools_ready", "app_campaign_ready")},
        ensure_ascii=False))
    print(f"Private result: {Path(args.output).resolve()}")
    return 0 if report.get("native_tools_ready") else 2


if __name__ == "__main__":
    raise SystemExit(main())
