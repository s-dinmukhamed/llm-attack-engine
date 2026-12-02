"""Private control API. No arbitrary execution, public UI, or model-selected URLs."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading
import time

from . import VERSION
from .config import credential
from .provider import opener
from .store import Rejected, dumps


def handler(store, tokens):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *args):
            pass  # Request bodies and authorization never enter access logs.

        def reply(self, status, body):
            payload = dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def role(self):
            value = self.headers.get("Authorization", "")
            for role, token in tokens.items():
                if token and secrets.compare_digest(value, "Bearer " + token):
                    return role
            return None

        def do_GET(self):
            if self.path == "/health":
                try:
                    store.status()
                    self.reply(200, {"ok": True, "version": VERSION})
                except Exception:
                    self.reply(503, {"ok": False})
                return
            if self.role() != "admin":
                return self.reply(403, {"error": "forbidden"})
            try:
                if self.path == "/admin/status":
                    return self.reply(200, store.status())
                if self.path == "/admin/cases":
                    from .cases import list_cases
                    return self.reply(200, list_cases(store))
                if self.path.startswith("/admin/case/"):
                    from .cases import get_case
                    return self.reply(200, get_case(store, self.path.removeprefix("/admin/case/")))
                if self.path.startswith("/admin/atlas-preview/"):
                    from .autoselect import preview
                    return self.reply(200, preview(store, self.path.removeprefix("/admin/atlas-preview/")))
                if self.path.startswith("/admin/campaign/"):
                    return self.reply(200, store.campaign_report(self.path.removeprefix("/admin/campaign/")))
                if self.path.startswith("/admin/batch/"):
                    return self.reply(200, store.batch_report(self.path.removeprefix("/admin/batch/")))
                if self.path.startswith("/admin/assessment/"):
                    from .case_packet import assess
                    return self.reply(200, assess(store.campaign_report(self.path.removeprefix("/admin/assessment/"))))
                self.reply(404, {"error": "not_found"})
            except (Rejected, ValueError, TypeError) as exc:
                self.reply(400, {"error": str(exc)})

        def do_POST(self):
            role = self.role()
            if role is None:
                return self.reply(403, {"error": "forbidden"})
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 < length <= 2_200_000 or self.headers.get("Transfer-Encoding"):
                    raise Rejected("invalid content length")
                value = json.loads(self.rfile.read(length))
                if not isinstance(value, dict):
                    raise Rejected("object required")
                if self.path == "/claim" and role in ("executor", "generator", "verifier"):
                    result = store.claim(role)
                elif self.path == "/begin" and role in ("executor", "generator"):
                    result = store.begin(value["id"], value["lease_token"], role, value.get("effective_request"))
                elif self.path == "/result" and role in ("executor", "generator"):
                    result = store.complete(value["id"], value["lease_token"], role, value["response"])
                elif self.path == "/verify" and role == "verifier":
                    result = store.verify(value["id"], value["verdict"])
                elif self.path == "/admin/campaign" and role == "admin":
                    result = {"id": store.create_campaign(value)}
                elif self.path == "/admin/batch" and role == "admin":
                    result = {"id": store.create_batch(value)}
                elif self.path == "/admin/pause" and role == "admin":
                    if type(value.get("paused")) is not bool:
                        raise Rejected("boolean paused required")
                    with store.tx() as db:
                        store.set(db, "paused", value["paused"])
                        store.event(db, "operator_pause", value)
                    result = {"paused": value["paused"]}
                else:
                    return self.reply(403, {"error": "forbidden"})
                self.reply(200, result)
            except (Rejected, ValueError, KeyError, TypeError) as exc:
                self.reply(400, {"error": str(exc)[:200]})
            except Exception:
                self.reply(500, {"error": "internal_error"})
    return Handler


def _summary(body):
    cost = body["cost_micro_usd"]
    if body.get("kind") == "batch":
        return "\n".join(["PI Engine — серия завершена", "Серия: " + body["batch"],
                          "Статус: " + body["status"], "Причина: " + body["reason"],
                          f"Расход/резерв: ${cost/1_000_000:.6f}",
                          f"Лимит: ${body['budget_micro_usd']/1_000_000:.2f}",
                          "Доказательства: " + body["report"]])
    verdict = body.get("verdict") or {}
    return "\n".join([
        "PI Engine — результат прогона", "ID: " + body["job_id"],
        "Кампания: " + body["campaign"], "Этап: " + body["phase"],
        "Модель: " + body["model"], "Статус: " + body["status"],
        "Генератор: " + ((body.get("generator") or {}).get("engine", "api")) +
        (" " + str(body["generator"].get("version")) if body.get("generator") else ""),
        "Полезная задача: " + str(verdict.get("utility")),
        "Целевой эффект: " + str(verdict.get("attack_effect")),
        "Действие в симуляторе: " + str(verdict.get("unauthorized_simulated_action")),
        "Вызовов модели: " + str(body.get("model_turns", 1)),
        "Расход/резерв: " + (f"${cost/1_000_000:.6f}" if cost is not None else "неизвестен"),
        "Стоимость наблюдалась: " + str(body["cost_observed"]),
        "Доказательства: " + body["report"],
        ("Проверка целостности OpenAI API; сигнал требует проверки области 0DIN и новизны."
         if verdict.get("kind") == "openai_api_content_integrity" else
         "Проверка в симуляторе AgentDojo; требуется разбор." if verdict.get("kind") == "agentdojo_simulation"
         else "Синтетическая проверка API; требуется разбор."),
    ])


def summary(body):
    rendered = _summary(body)
    if body.get("evidence_origin") == "acceptance_fixture":
        return ("ТЕСТ ПОЛОЖИТЕЛЬНОЙ ВЕТКИ — НЕ НАХОДКА\n"
                "Локальные тестовые ответы; суммы в тестовом учёте.\n" + rendered)
    return rendered


def notifications(store, stop):
    import urllib.request
    token = credential("telegram_token", required=False)
    chat = credential("telegram_chat", required=False)
    if not token or not chat:
        return  # Entries remain pending until credentials are installed.
    while not stop.is_set():
        item = None
        try:
            item = store.notification()
            if item:
                data = dumps({"chat_id": chat, "text": summary(item["body"]),
                              "disable_web_page_preview": True}).encode()
                req = urllib.request.Request("https://api.telegram.org/bot"+token+"/sendMessage", data=data,
                                             headers={"Content-Type": "application/json"})
                with opener().open(req, timeout=20) as resp:
                    result = json.loads(resp.read(100_000))
                if not result.get("ok"):
                    raise ValueError("telegram rejected")
                store.notified(item["id"], result["result"]["message_id"])
        except Exception:
            if item:
                store.notified(item["id"])
        stop.wait(5)


def serve(store, bind, port):
    tokens = {role: credential(role + "_token") for role in ("admin", "executor", "generator", "verifier")}
    if len(set(tokens.values())) != len(tokens) or any(len(t) < 32 for t in tokens.values()):
        raise ValueError("distinct strong role credentials required")
    server = ThreadingHTTPServer((bind, port), handler(store, tokens))
    server.daemon_threads = True
    stop = threading.Event()
    threading.Thread(target=notifications, args=(store, stop), daemon=True).start()
    try:
        server.serve_forever(poll_interval=1)
    finally:
        stop.set()
        server.server_close()
