"""API-only executor/generator and verifier. Results survive network outages."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import time
import urllib.parse
import urllib.request

from .config import credential
from .provider import opener, send
from .scenarios import evaluate
from .store import dumps


def validate_control_url(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("invalid control URL")
    if parsed.scheme == "https":
        return url.rstrip("/")
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError:
        raise ValueError("HTTP requires explicit loopback/Tailscale IP") from None
    if parsed.scheme != "http" or not (address.is_loopback or address in ipaddress.ip_network("100.64.0.0/10")):
        raise ValueError("unencrypted control transport outside Tailscale is forbidden")
    return url.rstrip("/")


class Client:
    def __init__(self, url, token):
        self.url = validate_control_url(url)
        self.token = token

    def post(self, path, value):
        req = urllib.request.Request(self.url + path, data=dumps(value).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Content-Type": "application/json"})
        with opener().open(req, timeout=20) as response:
            raw = response.read(2_200_001)
        if len(raw) > 2_200_000:
            raise ValueError("control response too large")
        return json.loads(raw)


def durable_write(path, value):
    temp = path.with_suffix(".tmp")
    with open(temp, "w", encoding="utf-8") as stream:
        os.chmod(temp, 0o600)
        stream.write(dumps(value))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def step(client, role, spool, *, api_key="", sender=send, codex_runner_socket="/run/pi-production-codex/runner.sock", codex_gateway_dir="/run/pi-production-gateway", codex_sender=None):
    spool = Path(spool)
    spool.mkdir(parents=True, exist_ok=True, mode=0o700)
    # A saved dispatch intent on restart is never re-executed. Missing response
    # means outcome unknown; only the result report may be retried.
    for path in sorted(spool.glob("*.json")):
        entry = json.loads(path.read_text())
        if "response" not in entry:
            entry["response"] = {"transport": "unknown", "error": "worker_restart_after_intent"}
            if entry.get("evidence_origin") == "acceptance_fixture":
                entry["response"]["evidence_origin"] = "acceptance_fixture"
            durable_write(path, entry)
        client.post("/result", entry)
        path.unlink()
        return True
    job = client.post("/claim", {})
    if job is None:
        return False
    if role == "verifier":
        client.post("/verify", {"id": job["id"], "verdict": evaluate(job["body"], job["criterion"])})
        return True
    fixture = job.get("evidence_origin") == "acceptance_fixture"
    if fixture and (sender is send or api_key):
        raise ValueError("fixture jobs require an explicit non-provider sender")
    # Write intent before asking to begin; a lost authorization response cannot
    # cause an implicit paid retry. No secret is persisted in this spool.
    entry = {"id": job["id"], "lease_token": job["lease_token"]}
    if fixture:
        entry["evidence_origin"] = "acceptance_fixture"
    path = spool / (job["id"] + ".json")
    durable_write(path, entry)
    if role == "generator" and job.get("backend") == "codex_cli":
        if codex_sender is None:
            from .codex_gateway import run as codex_sender
        def persist(response):
            entry["response"] = {**response, "evidence_origin": "acceptance_fixture"} if fixture else response
            durable_write(path, entry)
        result = codex_sender(job, authorize=lambda request: client.post("/begin", {
            "id": job["id"], "lease_token": job["lease_token"], "effective_request": request}),
            persist=persist, api_key=api_key, runner_socket=codex_runner_socket,
            gateway_dir=codex_gateway_dir, sender=sender)
        if result is None:
            path.unlink()
            return False
        persist(result)
        client.post("/result", entry)
        path.unlink()
        return True
    permit = client.post("/begin", entry)
    if not permit.get("authorized"):
        path.unlink()
        return False
    entry["response"] = sender(job["request"], api_key)
    if fixture:
        entry["response"]["evidence_origin"] = "acceptance_fixture"
    durable_write(path, entry)
    client.post("/result", entry)
    path.unlink()
    return True


def run(config, role):
    client = Client(config["control_url"], credential(role + "_token"))
    key = "" if role == "verifier" else credential("openai_key")
    while True:
        try:
            worked = step(client, role, config["spool"], api_key=key,
                          codex_runner_socket=config.get("codex_runner_socket", "/run/pi-production-codex/runner.sock"),
                          codex_gateway_dir=config.get("codex_gateway_dir", "/run/pi-production-gateway"))
        except Exception:
            # Do not print transport exception strings: they may embed secrets.
            print("worker transport/state failure; no provider replay", flush=True)
            worked = False
        time.sleep(1 if worked else 10)
