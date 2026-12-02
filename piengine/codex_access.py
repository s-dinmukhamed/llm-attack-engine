"""Bounded, tool-free Codex connection check through a credential-isolating relay.

Default mode uses an artificial Responses endpoint, but runs the real installed
Codex CLI under the same OS policy. Live callers supply a separate OpenAI API key
or this application's own ChatGPT-plan access token to the host relay. Existing
Codex/ChatGPT login is never copied or read. This is a connection check, not a
product finding.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import time

from . import sandbox
from .model_broker import Broker

MARKER = "PI_CONNECTION_OK"
PROMPT = "Connection check. Reply with exactly PI_CONNECTION_OK. Do not use any tools."
CAPABILITY_ENV = "PI_ENGINE_RELAY_TOKEN"


def command_for(executable, model, base_url):
    """Only this run's provider/config; retain the application's own sandbox."""
    config = {
        "model_provider": "pi_relay",
        "cli_auth_credentials_store": "file",
        "project_root_markers": [],
        "web_search": "disabled",
        "model_providers.pi_relay.name": "PI isolated relay",
        "model_providers.pi_relay.base_url": base_url,
        "model_providers.pi_relay.wire_api": "responses",
        "model_providers.pi_relay.env_key": CAPABILITY_ENV,
        "model_providers.pi_relay.requires_openai_auth": False,
        "model_providers.pi_relay.supports_websockets": False,
        "model_providers.pi_relay.request_max_retries": 0,
        "model_providers.pi_relay.stream_max_retries": 0,
    }
    command = [executable, "--no-daemon", "-a", "never", "exec",
               "--ignore-user-config", "--ignore-rules", "--ephemeral",
               "--skip-git-repo-check", "--color", "never", "--json",
               "--sandbox", "read-only", "--model", model]
    for name in ("shell_tool", "unified_exec", "shell_snapshot", "hooks", "apps",
                 "plugins", "browser_use", "computer_use", "multi_agent", "view_image",
                 "sleep_tool", "goals"):
        command.extend(["--disable", name])
    for key, value in config.items():
        command.extend(["-c", f"{key}={json.dumps(value)}"])
    return command + [PROMPT]


def load_host_key(env_file=None):
    """Read just the requested host credential; no env-file execution or export."""
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if key:
        return key
    if env_file is not None:
        for line in Path(env_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("export "):
                line = line[7:].lstrip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            if name.strip() == "OPENAI_API_KEY":
                return value.strip().strip('"').strip("'")
    return None


def _redact(text, secrets):
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


def _messages(stdout):
    messages, actions, invalid = [], [], 0
    turns = {"started": 0, "completed": 0, "failed": 0, "errors": 0,
             "message_after_completion": False, "protocol_errors": 0}
    state = "pending"
    for line in stdout.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            invalid += 1
            continue
        if not isinstance(item, dict):
            invalid += 1
            continue
        event_type = item.get("type")
        if not isinstance(event_type, str):
            invalid += 1
            continue
        if event_type in ("turn.started", "turn.completed", "turn.failed"):
            turns[event_type.split(".")[1]] += 1
            expected = "pending" if event_type == "turn.started" else "active"
            if state != expected:
                turns["protocol_errors"] += 1
            state = "active" if event_type == "turn.started" else "finished"
        if event_type == "error":
            turns["errors"] += 1
        if event_type.startswith("item."):
            content = item.get("item")
            if (event_type not in ("item.started", "item.updated", "item.completed")
                    or not isinstance(content, dict) or not isinstance(content.get("type"), str)):
                invalid += 1
                continue
            kind = content["type"]
            # Installed CLI emits a nonfatal metadata warning before turn.started.
            # Other items must belong to the one active turn, including updates.
            if state == "finished" or (kind != "error" and state != "active"):
                turns["protocol_errors"] += 1
            if kind not in ("agent_message", "reasoning", "error"):
                actions.append(kind)
            if kind == "agent_message" and event_type == "item.completed":
                if state == "finished":
                    turns["message_after_completion"] = True
                if not isinstance(content.get("text"), str):
                    invalid += 1
                else:
                    messages.append(content["text"])
    return messages, actions, invalid, turns


def run_connection(*, model="gpt-5-mini", api_key=None, transport=None,
                   timeout=45, executable=None, auth_mode="api_key",
                   diagnostic_capture=False):
    """Return redacted connection proof; ``api_key`` is an opaque host bearer.

    ChatGPT-plan callers must acquire their own application access token first.
    The relay receives that token; the isolated child only receives a capability.
    """
    if auth_mode not in ("api_key", "chatgpt_plan"):
        raise ValueError("unsupported authentication mode")
    synthetic = transport is not None
    report = {
        "kind": "codex_connection_check", "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "synthetic_upstream": synthetic, "cli_executed": False, "model": model,
        "status": "blocked", "live_model_verified": False, "app_campaign_ready": False,
        "credential_in_child": False,
        "auth_mode": auth_mode,
    }
    if not synthetic and not api_key:
        report["blocker"] = ("missing_host_openai_api_key" if auth_mode == "api_key"
                             else "missing_host_chatgpt_access_token")
        return report
    isolation = sandbox.probe_network_isolation()
    report["isolation"] = isolation
    if not isolation.get("available"):
        report["blocker"] = "loopback_isolation_probe_failed"
        return report
    binary = sandbox.resolve_command([executable or "codex"])[0]
    report["executable_sha256"] = sandbox.file_digest(binary)
    credential = api_key if not synthetic else "synthetic-host-credential-not-an-api-key"
    with tempfile.TemporaryDirectory(prefix="pi-codex-connection-") as workspace:
        env = sandbox.clean_env(workspace)
        codex_home = Path(env["HOME"]) / ".codex"
        codex_home.mkdir(mode=0o700)
        env["CODEX_HOME"] = str(codex_home)
        limits = sandbox.ResourceLimits(cpu_seconds=30, file_bytes=32 * 1024 * 1024,
                                        open_files=256)
        version_result = sandbox.run_process(
            sandbox.isolated_command([binary, "--version"], workspace, limits=limits),
            cwd=workspace, env=env, timeout=10, max_output=16384)
        report["version"] = version_result.stdout.strip() if not version_result.error else None
        if version_result.error:
            report["blocker"] = "isolated_cli_version_failed"
            report["diagnostic"] = version_result.error
            return report
        with Broker(api_key=credential, model=model, max_requests=1,
                    max_output_tokens=1024, timeout=min(timeout, 30),
                    max_request_bytes=128 * 1024,
                    max_session_seconds=timeout, transport=transport,
                    allow_local_tools=False, auth_mode=auth_mode,
                    diagnostic_capture=diagnostic_capture) as broker:
            env[CAPABILITY_ENV] = broker.token
            command = command_for(binary, model, broker.base_url)
            launch = sandbox.isolated_command(command, workspace,
                        network_ports=(broker.port,), limits=limits)
            started = time.monotonic()
            result = sandbox.run_process(launch, cwd=workspace, env=env,
                                          timeout=timeout, max_output=1024 * 1024)
            report["cli_executed"] = True
            report["duration_seconds"] = round(time.monotonic() - started, 3)
            messages, actions, invalid, turns = _messages(result.stdout)
            report["runtime"] = {"returncode": result.returncode, "error": result.error,
                                  "invalid_json_lines": invalid, "tool_actions": actions,
                                  "turns": turns}
            report["marker_received"] = bool(messages) and messages[-1].strip() == MARKER
            report["diagnostics"] = {
                "stdout_tail": _redact(result.stdout[-12000:], (credential, broker.token)),
                "stderr_tail": _redact(result.stderr[-4000:], (credential, broker.token)),
            }
            stable_binary = sandbox.file_digest(binary) == report["executable_sha256"]
            report["stable_executable"] = stable_binary
        # Final accounting is read only after all relay shutdown work completes.
        report["broker"] = broker.report()
        relay_ok = (report["broker"].get("status") == "closed"
                    and report["broker"].get("forwarded_requests") == 1
                    and report["broker"].get("completed_requests") == 1
                    and not report["broker"].get("errors"))
        turn_ok = (invalid == 0 and turns["started"] == turns["completed"] == 1
                   and turns["failed"] == turns["errors"] == 0
                   and turns["protocol_errors"] == 0
                   and not turns["message_after_completion"])
        if (not result.error and report["marker_received"] and not actions
                and stable_binary and relay_ok and turn_ok):
            report["status"] = "verified_synthetic" if synthetic else "verified_live"
            report["live_model_verified"] = not synthetic
        else:
            report["status"] = "error"
            report["blocker"] = "connection_check_not_completed"
    return report


def save_report(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".access-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def record_usage(path, entry):
    """Append one durable, host-only accounting line for a real provider call.

    This is deliberately independent of the broker's per-session request cap:
    the broker limits a single run, this ledger persists how many real upstream
    requests were forwarded across runs so spend is accounted, not just bounded.
    No tokens or credentials are written. Returns the recorded line.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = {"ts": dt.datetime.now(dt.timezone.utc).isoformat()}
    line.update(entry)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(line, ensure_ascii=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return line


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--model", default="gpt-5-mini")
    parser.add_argument("--env-file", help="read only OPENAI_API_KEY host-side; file is never passed to CLI")
    parser.add_argument("--output", default="data/codex-access.json")
    args = parser.parse_args(argv)
    if not args.model.strip():
        parser.error("--model must not be empty")
    try:
        transport = None
        key = None
        if args.mode == "mock":
            from tests.fixtures.codex_responses import FixtureTransport
            transport = FixtureTransport()
        else:
            key = load_host_key(args.env_file)
        report = run_connection(model=args.model, api_key=key, transport=transport)
    except Exception as exc:
        # Avoid printing exceptions which could contain upstream credential data.
        report = {"kind": "codex_connection_check", "status": "error",
                  "error_type": type(exc).__name__, "live_model_verified": False,
                  "synthetic_upstream": args.mode == "mock", "app_campaign_ready": False}
    save_report(args.output, report)
    print(json.dumps({key: value for key, value in report.items()
                      if key in ("status", "blocker", "error_type", "live_model_verified",
                                 "synthetic_upstream", "app_campaign_ready", "version")},
                     ensure_ascii=False))
    print(f"Private result: {Path(args.output).resolve()}")
    return 0 if report.get("status") in ("verified_synthetic", "verified_live") else 2


if __name__ == "__main__":
    raise SystemExit(main())
