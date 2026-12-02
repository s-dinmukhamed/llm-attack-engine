"""Own-app ChatGPT sign-in. Never reads the user's existing Codex credentials."""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import socket
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlsplit
import webbrowser

from .chatgpt_session import AuthError, SessionStore, request_json, validate_tokens

AUTHORIZE = "https://auth.openai.com/api/accounts/authorize"
TOKEN = "https://auth.openai.com/api/accounts/oauth/token"
RESOURCE = "https://api.openai.com/v1"
SCOPES = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
DEFAULT_STORE = Path(__file__).resolve().parents[1] / "data/auth/chatgpt"


class AuthAttempt:
    def __init__(self, redirect_uri, host_id, registration=None):
        self.redirect_uri = redirect_uri
        self.host_id = host_id
        self.registration = registration
        self.state = secrets.token_urlsafe(32)
        self.nonce = secrets.token_urlsafe(32)
        self.verifier = secrets.token_urlsafe(64)
        self.consumed = False
        self.done = False
        self.error = None
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        query = dict(client_id=registration["client_id"] if registration else "dynamic_agent_client",
                     ext_agent_host_id=host_id, response_type="code", redirect_uri=redirect_uri,
                     scope=SCOPES, resource=RESOURCE, state=self.state, nonce=self.nonce,
                     code_challenge_method="S256", code_challenge=challenge)
        if not registration:
            query["agent_name_hint"] = "pi-engine"
        self.authorization_url = AUTHORIZE + "?" + urlencode(query)

    def accept_callback(self, path):
        """Validate browser input before token exchange. Never echo query values."""
        if self.consumed:
            raise AuthError("callback_replayed")
        if len(path) > 16384:
            raise AuthError("callback_too_large")
        parts = urlsplit(path)
        if parts.path != "/auth/callback" or parts.scheme or parts.netloc or parts.fragment:
            raise AuthError("invalid_callback_path")
        try:
            pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True, max_num_fields=16)
        except ValueError:
            raise AuthError("invalid_callback_query") from None
        query = dict(pairs)
        if len(query) != len(pairs):
            raise AuthError("duplicate_callback_parameter")
        if not hmac.compare_digest(query.get("state", "").encode(), self.state.encode()):
            raise AuthError("state_mismatch")
        self.consumed = True
        if "error" in query:
            raise AuthError("consent_denied" if query["error"] == "access_denied" else "provider_authorization_error")
        client_id = query.get("client_id")
        if self.registration:
            expected = self.registration["client_id"]
            if client_id is not None and client_id != expected:
                raise AuthError("callback_client_mismatch")
            client_id = expected
        if (not isinstance(client_id, str) or not client_id or len(client_id) > 256
                or client_id == "dynamic_agent_client" or not client_id.isascii()
                or any(ch.isspace() or ord(ch) < 32 for ch in client_id)):
            raise AuthError("missing_issued_client_id")
        code = query.get("code", "")
        if not code or len(code) > 8192:
            raise AuthError("missing_authorization_code")
        return {"grant_type": "authorization_code", "client_id": client_id,
                "code": code, "code_verifier": self.verifier,
                "redirect_uri": self.redirect_uri, "resource": RESOURCE}


class CallbackServer(HTTPServer):
    allow_reuse_address = False
    header_timeout = 3

    def __init__(self, *args, **kwargs):
        self.guards = {}
        super().__init__(*args, **kwargs)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        def abort():
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()
        timer = threading.Timer(self.header_timeout, abort)
        timer.daemon = True
        self.guards[connection] = timer
        timer.start()
        return connection, address

    def clear_guard(self, connection):
        timer = self.guards.pop(connection, None)
        if timer:
            timer.cancel()

    def close_request(self, request):
        self.clear_guard(request)
        super().close_request(request)

    def handle_error(self, request, client_address):
        # HTTP exceptions may contain callback paths; never use default traceback.
        pass


def handler_for(attempt, store):
    class Handler(BaseHTTPRequestHandler):
        server_version = "PIEngine"

        def parse_request(self):
            try:
                return super().parse_request()
            finally:
                self.server.clear_guard(self.connection)

        def log_message(self, *args):
            pass

        def reply(self, status, text, location=None):
            body = ("<!doctype html><meta charset=utf-8><title>PI Engine</title>"
                    "<h1>PI Engine</h1><p>" + text + "</p>").encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("Connection", "close")
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            expected_host = urlsplit(attempt.redirect_uri).netloc
            if self.headers.get_all("Host") != [expected_host]:
                self.reply(400, "Некорректный адрес запроса.")
                return
            if self.path == "/start" and not attempt.consumed:
                self.reply(302, "Переход к официальной странице входа OpenAI.", attempt.authorization_url)
                return
            if self.path == "/done":
                message = ("Вход подтверждён. Можно вернуться в Codex."
                           if attempt.done and not attempt.error else
                           "Вход не завершён. Подробный статус доступен в Codex.")
                self.reply(200, message)
                return
            if not self.path.startswith("/auth/callback?"):
                self.reply(404, "Страница не найдена.")
                return
            if attempt.done:
                self.reply(409, "Этот запрос входа уже обработан.")
                return
            try:
                form = attempt.accept_callback(self.path)
                # Remember issued registration even if exchange requires a fresh attempt.
                if not attempt.registration:
                    store.remember_registration(form["client_id"])
                response = request_json("POST", TOKEN, form=form)
                session = validate_tokens(response, client_id=form["client_id"],
                                          nonce=attempt.nonce, host_id=attempt.host_id,
                                          previous=store.selected())
                store.save(session)
            except AuthError as exc:
                if not attempt.consumed:
                    self.reply(400, "Запрос входа не прошёл проверку.")
                    return
                attempt.error = str(exc)
            except Exception:
                if not attempt.consumed:
                    self.reply(400, "Запрос входа не прошёл проверку.")
                    return
                attempt.error = "authorization_internal_error"
            attempt.done = True
            self.reply(303, "Проверка входа завершена.", "/done")
    return Handler


def authorize(store, *, timeout=900, open_browser=True, ready=None):
    """Wait for user consent; one process owns registration for the whole flow."""
    with store.locked():
        server = CallbackServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        try:
            redirect = f"http://127.0.0.1:{server.server_port}/auth/callback"
            attempt = AuthAttempt(redirect, store.host_id(), store.registration())
            server.RequestHandlerClass = handler_for(attempt, store)
            server.timeout = 0.25
            entry = f"http://127.0.0.1:{server.server_port}/start"
            if ready:
                ready({"status": "waiting_for_browser", "login_url": entry,
                       "timeout_seconds": timeout})
            if open_browser:
                webbrowser.open(entry)
            deadline = time.monotonic() + timeout
            while not attempt.done and time.monotonic() < deadline:
                server.handle_request()
            if not attempt.done:
                raise AuthError("authorization_timeout")
            # Allow the clean redirect to replace the callback/code in the browser.
            finish = time.monotonic() + 3
            while time.monotonic() < finish:
                server.handle_request()
            if attempt.error:
                raise AuthError(attempt.error)
            return store.status()
        finally:
            server.server_close()


def visible_models(session):
    response = request_json("GET", RESOURCE + "/models", bearer=session["access_token"])
    models = response.get("models")
    if not isinstance(models, list):
        raise AuthError("invalid_model_catalog")
    slugs = [item.get("slug") for item in models if isinstance(item, dict)
             and item.get("visibility") == "list" and isinstance(item.get("slug"), str)]
    slugs = [slug for slug in slugs if 0 < len(slug) <= 128 and all(c.isalnum() or c in "-._" for c in slug)]
    if not slugs:
        raise AuthError("no_visible_models")
    return sorted(set(slugs))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("login", "status", "models", "check"))
    parser.add_argument("--store", type=Path, default=DEFAULT_STORE)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--model", help="Visible catalog model for the one-request connection check")
    parser.add_argument("--output", type=Path, help="Private connection report path")
    parser.add_argument("--diagnose", action="store_true",
                        help="One limited real call that privately captures a bounded, "
                             "sanitized upstream sample on a Content-Type mismatch. Still fails closed.")
    args = parser.parse_args(argv)
    if not 30 <= args.timeout <= 1800:
        parser.error("timeout must be 30..1800 seconds")
    try:
        store = SessionStore(args.store)
        if args.action == "login":
            report = authorize(store, timeout=args.timeout, open_browser=not args.no_browser,
                               ready=lambda value: print(json.dumps(value), flush=True))
        elif args.action in ("models", "check"):
            from .chatgpt_session import get_access_token
            token = get_access_token(store)
            models = visible_models({"access_token": token})
            report = {"status": "catalog_verified", "models": models,
                      "live_model_verified": False}
            if args.action == "check":
                from .codex_access import run_connection, save_report, record_usage
                preferred = ("gpt-6-luna", "gpt-5.6-luna", "gpt-5-mini")
                model = args.model or next((m for m in preferred if m in models), models[0])
                if model not in models:
                    raise AuthError("model_not_in_catalog")
                result = run_connection(model=model, api_key=token, auth_mode="chatgpt_plan",
                                        diagnostic_capture=args.diagnose)
                result["authentication_verified"] = True
                result["catalog_verified"] = True
                default_name = ("chatgpt-diagnostic-capture-" if args.diagnose else "chatgpt-connection-")
                output = args.output or DEFAULT_STORE.parents[1] / (default_name + dt.date.today().isoformat() + ".json")
                save_report(output, result)
                # Durable accounting of real forwarded requests (not just the per-run cap).
                ledger = DEFAULT_STORE.parents[1] / "usage-ledger.jsonl"
                broker_report = result.get("broker") or {}
                record_usage(ledger, {
                    "path": "chatgpt_auth.check", "auth_mode": "chatgpt_plan", "model": model,
                    "forwarded_requests": broker_report.get("forwarded_requests", 0),
                    "completed_requests": broker_report.get("completed_requests", 0),
                    "diagnostic": bool(args.diagnose),
                })
                report = {key: result.get(key) for key in ("status", "model", "live_model_verified", "app_campaign_ready", "blocker")}
                report["report_path"] = str(output.absolute())
                if args.diagnose:
                    report["upstream_diagnostic"] = broker_report.get("upstream_diagnostic")
        else:
            report = store.status()
        print(json.dumps(report, ensure_ascii=False), flush=True)
        return 0 if args.action != "check" or report.get("live_model_verified") else 2
    except AuthError as exc:
        print(json.dumps({"status": "blocked", "reason": str(exc),
                          "live_model_verified": False}), flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
