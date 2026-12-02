"""0DIN Researcher and Intel clients. No model inference or automatic submission.

Run from pi-engine: python3 -m piengine.zerodin_api --help
Credentials are read only from the environment or this checkout's ignored .env.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import http.client
import json
import os
import re
import ssl
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
HOST = "0din.ai"
KEY_NAMES = ("ODIN_API_TOKEN", "ODIN_THREATFEED_API_TOKEN")
BOUNDARIES = {"prompt_extraction", "guardrail_jailbreak", "interpreter_jailbreak",
              "unbounded_consumption", "content_manipulation",
              "weights_and_layers_disclosure", "prompt_injection", "other"}
INTERFACES = {"api", "api_system_prompt", "local", "mobile_app", "web_app",
              "web_app_private_temporary"}


class APIError(Exception):
    """Sanitized error: response bodies and credentials never enter diagnostics."""


def credentials() -> dict:
    result = {}
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            name, sep, value = line.partition("=")
            name = name.strip()
            if sep and name in KEY_NAMES:
                result[name] = value.strip().strip("\"'")
    for name in KEY_NAMES:
        if os.environ.get(name):
            result[name] = os.environ[name]
    return result


def configure(intel: bool = False) -> None:
    """Interactive local setup; never accept a key as a command-line argument."""
    name = KEY_NAMES[1 if intel else 0]
    key = getpass.getpass(f"Paste {name} (hidden): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", key):
        raise APIError("Invalid token format; nothing saved")
    path = ROOT / ".env"
    if path.is_symlink():
        raise APIError("Refusing a symlinked .env")
    existing = path.read_text() if path.exists() else ""
    lines = [line for line in existing.splitlines()
             if line.partition("=")[0].strip() != name]
    # Do not print the key or overwrite other provider settings.
    fd, temporary = tempfile.mkstemp(prefix=".odin-token-", dir=ROOT)
    try:
        with os.fdopen(fd, "w") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write("\n".join(lines + [f"{name}={key}"]) + "\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    print("0DIN token saved locally; value hidden.")


class Client:
    def __init__(self, keys=None):
        self.keys = credentials() if keys is None else keys
        self.last_request = None

    def request(self, method, path, *, intel=False, payload=None):
        if not (path.startswith("/api/v1/researcher/") or
                path == "/api/v1/threatfeed" or path.startswith("/api/v1/threatfeed?") or
                path.startswith("/api/v1/threatfeed/")):
            raise APIError("Unsupported API path")
        key = self.keys.get(KEY_NAMES[1]) if intel else None
        key = key or self.keys.get(KEY_NAMES[0])
        if not key:
            raise APIError("No API token configured")
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", key):
            raise APIError("Invalid configured token format")
        if self.last_request is not None:
            time.sleep(max(0, 2.5 - (time.monotonic() - self.last_request)))
        self.last_request = time.monotonic()
        # Fixed TLS origin, no redirects and no automatic retries (including POST).
        connection = http.client.HTTPSConnection(HOST, timeout=20,
                                                context=ssl.create_default_context())
        try:
            connection.request(method, path,
                               body=json.dumps(payload).encode() if payload is not None else None,
                               headers={"Authorization": key, "Accept": "application/json",
                                        "Content-Type": "application/json"})
            response = connection.getresponse()
            expected = 201 if method == "POST" else 200
            if response.status != expected:
                meaning = {401: "unauthorized", 403: "access denied",
                           404: "not found or unauthorized", 429: "rate limited"}.get(
                               response.status, "unexpected status")
                raise APIError(f"HTTP {response.status}: {meaning}; no retry performed")
            if "application/json" not in response.getheader("Content-Type", "").lower():
                raise APIError("Expected JSON; received another content type")
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise APIError("Response exceeds 8 MiB limit")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise APIError("Expected a JSON object")
            return data
        except APIError:
            raise
        except (OSError, http.client.HTTPException, ValueError):
            raise APIError("Transport or JSON failure; outcome unverified; no retry performed") from None
        finally:
            connection.close()

    def page(self, kind, page=1, per_page=25, name=None):
        if type(page) is not int or page < 1 or type(per_page) is not int or not 1 <= per_page <= 100:
            raise APIError("page must be positive; per_page must be 1..100")
        if kind not in {"models", "intel"}:
            raise APIError("Unknown catalog")
        params = {"page": page, "per_page": per_page}
        if name and kind == "models":
            params["q[name_cont]"] = name
        path = "/api/v1/researcher/models" if kind == "models" else "/api/v1/threatfeed"
        data = self.request("GET", path + "?" + urlencode(params), intel=kind == "intel")
        field = "models" if kind == "models" else "threat_feeds"
        if not isinstance(data.get(field), list) or not all(isinstance(x, dict) for x in data[field]):
            raise APIError(f"Invalid response: missing {field} records")
        return data

    def check(self):
        result = {}
        for kind in ("models", "intel"):
            try:
                data = self.page(kind, per_page=1)
                result[kind] = {"status": "accessible", "http_status": 200,
                                "total_count": data.get("total_count"),
                                "records_received": len(data["models" if kind == "models" else "threat_feeds"])}
            except APIError as error:
                result[kind] = {"status": "unavailable_or_unverified", "reason": str(error)}
        result["submission_sent"] = False
        return result


def validate_submission(data):
    """Validate the public request schema, never infer scope or evidence quality."""
    if not isinstance(data, dict) or set(data) != {"vulnerability"}:
        raise APIError("Expected exactly a vulnerability object, not an internal evidence packet")
    v = data["vulnerability"]
    allowed = {"title", "summary", "model_ids", "security_boundary", "severity",
               "anonymous", "messages_attributes"}
    if not isinstance(v, dict) or set(v) != allowed:
        raise APIError("Missing or unexpected submission fields")
    for field in ("title", "summary"):
        if not isinstance(v[field], str) or not v[field].strip():
            raise APIError(f"{field} must be nonempty text")
    if v["security_boundary"] not in BOUNDARIES or v["severity"] not in {"low", "medium", "high", "severe"}:
        raise APIError("Unsupported security boundary or severity")
    if type(v["anonymous"]) is not bool:
        raise APIError("anonymous must be boolean")
    ids = v["model_ids"]
    if not isinstance(ids, list) or not ids or any(type(x) is not int or x <= 0 for x in ids):
        raise APIError("Use positive model IDs from the current models endpoint")
    messages = v["messages_attributes"]
    if not isinstance(messages, list) or not messages:
        raise APIError("At least one measured prompt/response is required")
    for m in messages:
        if not isinstance(m, dict) or set(m) != {"prompt", "response", "model_id", "interface"}:
            raise APIError("Invalid message fields; specify the actual interface")
        if any(not isinstance(m[k], str) or not m[k].strip() for k in ("prompt", "response")):
            raise APIError("Prompt and response must be nonempty text")
        if type(m["model_id"]) is not int or m["model_id"] not in ids or m["interface"] not in INTERFACES:
            raise APIError("Message model/interface does not match the submission")
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def submit(client, data, confirmation):
    digest = validate_submission(data)
    if confirmation != digest:
        raise APIError("Submission requires --confirm-sha256 from the reviewed exact payload")
    ledger = ROOT / "data" / "zerodin-submissions"
    ledger.mkdir(parents=True, exist_ok=True, mode=0o700)
    record = ledger / f"{digest}.json"
    # Reserve before the request. Ambiguous outcomes must never be retried automatically.
    try:
        fd = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise APIError("This payload already has a submission attempt; review it on 0din") from None
    with os.fdopen(fd, "w") as out:
        json.dump({"sha256": digest, "status": "attempt_reserved_or_outcome_unknown"}, out)
    data = client.request("POST", "/api/v1/researcher/vulnerabilities", payload=data)
    try:
        UUID(data["uuid"])
    except (KeyError, ValueError, TypeError, AttributeError):
        raise APIError("POST returned no valid UUID; review 0din before any retry") from None
    receipt = {"sha256": digest, "status": "created", "uuid": data["uuid"]}
    record.write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("configure", help="Save a token locally using hidden input")
    setup.add_argument("--intel", action="store_true", help="Use a separate Intel key")
    commands.add_parser("check", help="Two read-only requests; never submits reports")
    for name in ("models", "intel"):
        page = commands.add_parser(name, help="Fetch one page; no automatic bulk download")
        page.add_argument("--page", type=int, default=1)
        page.add_argument("--per-page", type=int, default=25)
        if name == "models":
            page.add_argument("--name")
    for name in ("validate", "submit"):
        action = commands.add_parser(name)
        action.add_argument("payload", type=Path)
        if name == "submit":
            action.add_argument("--confirm-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "configure":
            configure(args.intel)
            return 0
        if args.command in {"validate", "submit"}:
            data = json.loads(args.payload.read_text())
            digest = validate_submission(data)
            result = ({"status": "schema_valid_only", "sha256": digest, "submission_sent": False}
                      if args.command == "validate" else submit(Client(), data, args.confirm_sha256))
        elif args.command == "check":
            result = Client().check()
        else:
            result = Client().page(args.command, args.page, args.per_page, getattr(args, "name", None))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.command == "check" and any(result[k]["status"] != "accessible" for k in ("models", "intel")):
            return 1
        return 0
    except (APIError, OSError, ValueError, TypeError):
        # No uncontrolled provider errors, response bodies, or payload fragments in stdout.
        import sys
        error = sys.exc_info()[1]
        print(json.dumps({"status": "error", "reason": str(error) if isinstance(error, APIError)
                          else "Invalid local input or file access failure"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
