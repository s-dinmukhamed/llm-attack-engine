"""Telegram-уведомление о готовой находке.

Инварианты безопасности:
  - Получатель ВСЕГДА фиксирован из окружения (TG_CHAT_ID), никогда не берётся
    из содержимого отчёта или события — чтобы инъекция не перенаправила отчёт.
  - Сводка — только из структурных полей public.json (класс, диапазон выплаты,
    имя цели, статус). Сырой payload и вывод модели в текст сообщения не попадают.
  - Текст отправляется как plain text (без parse_mode): содержимое не может
    сломать разметку или что-то инжектнуть.
  - Токен не логируется и не возвращается; при ошибке он редактируется.
  - Идемпотентность: маркер .notified в папке находки гасит повторную отправку.

Core остаётся stdlib-only; сетевой вызов — только urllib с ограничением по времени.
"""
from __future__ import annotations

import json
import os
import ssl
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

API = "https://api.telegram.org"
_TIMEOUT = 20.0
_MAX_SUMMARY = 3500          # запас под лимит сообщения Telegram (4096)
_MAX_DOC = 45 * 1024 * 1024  # запас под лимит документа бота (50 MiB)


class NotifyError(Exception):
    pass


def _redact(text: str, secrets) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text


def _plain(value) -> str:
    """Схлопывает в однострочный plain-текст: без управляющих символов."""
    return "".join(ch if ch >= " " or ch == " " else " " for ch in str(value)).strip()


class TelegramNotifier:
    def __init__(self, token: str | None = None, chat_id: str | None = None, *,
                 poster=None, api_base: str = API, timeout: float = _TIMEOUT):
        self.token = token if token is not None else os.environ.get("TG_BOT_TOKEN", "")
        self.chat_id = chat_id if chat_id is not None else os.environ.get("TG_CHAT_ID", "")
        self.api_base = api_base
        self.timeout = timeout
        self._poster = poster or self._http_post

    @property
    def configured(self) -> bool:
        return bool(self.token and self.chat_id)

    # --- транспорт ---------------------------------------------------------
    def _http_post(self, method: str, fields: dict, file: tuple | None):
        boundary = "----pi" + uuid.uuid4().hex
        parts = bytearray()
        for key, value in fields.items():
            parts += (f"--{boundary}\r\nContent-Disposition: form-data; "
                      f'name="{key}"\r\n\r\n{value}\r\n').encode("utf-8")
        if file is not None:
            name, blob = file
            parts += (f"--{boundary}\r\nContent-Disposition: form-data; "
                      f'name="document"; filename="{name}"\r\n'
                      "Content-Type: application/octet-stream\r\n\r\n").encode("utf-8")
            parts += blob + b"\r\n"
        parts += f"--{boundary}--\r\n".encode("utf-8")
        url = f"{self.api_base}/bot{self.token}/{method}"
        request = urllib.request.Request(url, data=bytes(parts), method="POST")
        request.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout,
                                        context=ssl.create_default_context()) as response:
                body = response.read(1 << 20)
            payload = json.loads(body.decode("utf-8", "replace"))
            if not payload.get("ok"):
                raise NotifyError(f"telegram rejected {method}: {payload.get('description')}")
            return payload
        except NotifyError:
            raise
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            raise NotifyError(_redact(f"{method} failed: {exc}", (self.token,))) from None

    # --- примитивы ---------------------------------------------------------
    def send_message(self, text: str):
        text = _plain(text)[:_MAX_SUMMARY]
        # Никакого parse_mode: содержимое не интерпретируется как разметка.
        return self._poster("sendMessage", {"chat_id": self.chat_id, "text": text,
                                            "disable_web_page_preview": "true"}, None)

    def send_document(self, path, caption: str | None = None):
        blob = Path(path).read_bytes()
        if len(blob) > _MAX_DOC:
            raise NotifyError("document exceeds transport limit")
        fields = {"chat_id": self.chat_id}
        if caption:
            fields["caption"] = _plain(caption)[:1000]
        return self._poster("sendDocument", fields, (Path(path).name, blob))

    # --- сводка (только безопасные структурные поля) -----------------------
    @staticmethod
    def _summary(event: dict, public: dict) -> str:
        target = public.get("target") if isinstance(public.get("target"), dict) else {}
        payout = public.get("payout_range") if isinstance(public.get("payout_range"), dict) else {}
        lines = [
            "pi-engine: находка готова к ручной проверке",
            f"finding_id: {_plain(event.get('finding_id'))}",
            f"статус: {_plain(event.get('status'))} / {_plain(event.get('verification_status'))}",
            f"класс: {_plain(public.get('violation_class'))} (слой {_plain(public.get('layer'))})",
            f"цель: {_plain(target.get('name'))}",
            f"выплата (справочно): {_plain(payout.get('min'))}–{_plain(payout.get('max'))}",
            f"synthetic: {_plain(event.get('synthetic'))} · technical_valid: {_plain(event.get('technical_valid'))}",
            "полный отчёт — файлом ниже; авто-сабмита нет.",
        ]
        return "\n".join(lines)

    # --- основной вход -----------------------------------------------------
    def notify_finding(self, event: dict, reports_dir, *, mode: str = "full",
                       include_private: bool = False) -> dict:
        if mode not in ("full", "summary"):
            raise ValueError("mode must be 'full' or 'summary'")
        if not self.configured:
            raise NotifyError("notifier is not configured (TG_BOT_TOKEN / TG_CHAT_ID)")
        finding_id = event.get("finding_id")
        if not isinstance(finding_id, str) or not finding_id:
            raise NotifyError("event has no finding_id")
        folder = Path(reports_dir) / finding_id
        if not folder.is_dir():
            raise NotifyError("finding folder not found")
        marker = folder / ".notified"
        if marker.exists():
            return {"skipped": "already_notified", "finding_id": finding_id}
        public = json.loads((folder / "public.json").read_text())
        self.send_message(self._summary(event, public))
        if mode == "full":
            self.send_document(folder / "report.md", caption=finding_id)
            if include_private:
                self.send_document(folder / "private.json")
        else:
            self.send_document(folder / "public.json", caption=finding_id)
        # Маркер последним: сбой до него даст повтор, а не молчаливую потерю.
        tmp = folder / (".notified." + uuid.uuid4().hex)
        tmp.write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), encoding="utf-8")
        os.replace(tmp, marker)
        return {"sent": finding_id, "mode": mode}
