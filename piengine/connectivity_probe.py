"""Небиллинговый фазовый зонд доступа к hosted-провайдеру.

Назначение — диагностировать `APITimeoutError` живого generation-прогона НЕ тратя
generation-квоту. Зонд выполняет один GET к каталогу моделей (`/models`) и
измеряет длительность каждой фазы транспорта по отдельности:

    DNS → TCP connect → TLS handshake → отправка запроса → первый байт → слив тела.

Так различаются принципиально разные причины одинакового по виду тайм-аута:
заблокированный egress (DNS/connect/TLS), медленный провайдер/сеть
(нет первого байта, медленный ответ) и ошибка самого каталога (HTTP-статус).

Безопасность и границы:
- Без `--live` печатается только план: без `.env`, без сети, без ключа.
- Redirects не выполняются (307/308 могли бы повторить запрос); статус 3xx
  фиксируется как `http_error`, тело по нему не читается отдельно.
- Общий дедлайн жёсткий; на каждую фазу выдаётся остаток общего бюджета.
- Каталожный GET не расходует generation requests и не является inference.
- В артефакт не попадают ключ, заголовки и тело ответа. Сохраняются только
  тайминги, HTTP-статус, объём прочитанных байт (с ограничением) и, опционально,
  факт присутствия заданного model-id (поиск в пределах capped-байтов).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import clients, runner
from .pipeline import _atomic_write

# Мягкий порог: ответ медленнее него согласуется с generation-тайм-аутом по
# латентности пути, а не по блокировке egress. Это не доказательство причины.
SOFT_LATENCY_MS = 8000.0
# Сколько байт тела каталога максимум читаем (для json/model-id проверки).
BODY_CAP_BYTES = 262144
# Порядок фаз транспорта. Классификация опирается на последнюю НЕ пройденную.
PHASES = ("dns", "connect", "tls", "send", "first_byte", "drain")

# Причины, согласующиеся с наблюдавшимся generation-тайм-аутом (не диагноз).
_TIMEOUT_CONSISTENT = {
    "dns": "egress-blocked-or-dns",
    "connect": "egress-blocked-or-tcp",
    "tls": "tls-handshake-stall",
    "send": "request-send-stall",
    "first_byte": "provider-or-path-latency",
}
_CLASSIFICATION = {
    "dns": "dns_failure", "connect": "connect_failure", "tls": "tls_failure",
    "send": "send_failure", "first_byte": "no_first_byte", "drain": "body_read_failure",
}


def probe_target(backend: str) -> dict:
    """Хост/порт/путь каталога из конфигурации бэкенда. `base_url=None` → дефолт
    OpenAI. Путь нормализуется к `.../models`; query не используется."""
    cfg = clients.BACKENDS.get(backend)
    if not cfg:
        raise ValueError(f"unknown backend: {backend}")
    base = cfg["base_url"] or "https://api.openai.com/v1/"
    parts = urlsplit(base)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"backend {backend} has no https base_url")
    root = parts.path if parts.path.endswith("/") else parts.path + "/"
    return {"backend": backend, "key_env": cfg["key_env"], "host": parts.hostname,
            "port": parts.port or 443, "path": root + "models"}


def classify(phases: dict, *, failed_phase, status, soft_latency_ms=SOFT_LATENCY_MS) -> dict:
    """Чистая классификация по завершённым таймингам фаз, упавшей фазе и HTTP-статусу.

    `phases` — {имя_фазы: длительность_сек} только для завершённых фаз.
    `failed_phase` — имя упавшей/просроченной фазы либо None.
    `status` — наблюдавшийся HTTP-статус (int) либо None.
    """
    verdict = {"total_ms": round(sum(phases.values()) * 1000, 1),
               "phase_ms": {name: round(phases[name] * 1000, 1)
                            for name in PHASES if name in phases}}
    if failed_phase is not None:
        if failed_phase not in PHASES:
            raise ValueError(f"unknown phase: {failed_phase}")
        verdict["classification"] = _CLASSIFICATION[failed_phase]
        verdict["failed_phase"] = failed_phase
        verdict["reachable"] = False
        hint = _TIMEOUT_CONSISTENT.get(failed_phase)
        if hint:
            verdict["timeout_consistent_with"] = hint
        return verdict
    # Все транспортные фазы прошли → статус обязателен.
    if not isinstance(status, int):
        raise ValueError("completed transport requires an integer HTTP status")
    verdict["http_status"] = status
    if 200 <= status < 300:
        slow = verdict["total_ms"] > soft_latency_ms
        verdict["classification"] = "slow_response" if slow else "reachable"
        verdict["reachable"] = True
        if slow:
            verdict["timeout_consistent_with"] = "provider-or-path-latency"
    else:
        verdict["classification"] = "http_error"
        verdict["reachable"] = False
    return verdict


class _PhaseError(Exception):
    """Ошибка внутри конкретной фазы транспорта; несёт её имя и тип причины."""
    def __init__(self, phase, cause):
        super().__init__(phase)
        self.phase = phase
        self.cause_type = type(cause).__name__


def run_phases(primitives, *, seed=None, now=time.monotonic) -> dict:
    """Последовательно выполняет фазы из `primitives`, замеряя каждую через `now`.

    `primitives` — объект с методами dns/connect/tls/send/first_byte/drain; каждый
    принимает общий `ctx` (dict) и обновляет его. `seed` инициализирует ctx (напр.
    model_id для фазы drain). Сбой любой фазы останавливает последовательность и
    фиксирует её имя. Реальные примитивы делают I/O; тесты подставляют фейковые
    с детерминированным продвижением `now`.
    """
    ctx: dict = dict(seed or {})
    durations: dict = {}
    failed_phase = None
    cause_type = None
    try:
        for name in PHASES:
            fn = getattr(primitives, name)
            start = now()
            try:
                fn(ctx)
            except _PhaseError:
                raise
            except Exception as exc:  # noqa: BLE001 — фазу помечаем явно ниже
                raise _PhaseError(name, exc) from exc
            durations[name] = now() - start
    except _PhaseError as exc:
        failed_phase = exc.phase
        cause_type = exc.cause_type
    return {"phases": durations, "failed_phase": failed_phase,
            "failed_cause_type": cause_type,
            "status": ctx.get("status"), "body": ctx.get("body", {})}


class _SocketPrimitives:
    """Реальный транспорт поверх stdlib socket/ssl. Остаток общего дедлайна —
    тайм-аут каждой фазы, поэтому общий бюджет соблюдается без скрытых повторов."""
    def __init__(self, target, api_key, *, deadline, now=time.monotonic):
        self.target, self.api_key = target, api_key
        self.deadline, self.now = deadline, now
        self.sock = None
        # NB: не называть атрибут `tls` — это затенило бы одноимённый метод-фазу.
        self.tls_sock = None

    def _remaining(self):
        left = self.deadline - self.now()
        if left <= 0:
            raise TimeoutError("overall deadline exceeded")
        return left

    def dns(self, ctx):
        ctx["addrinfo"] = socket.getaddrinfo(
            self.target["host"], self.target["port"], proto=socket.IPPROTO_TCP)

    def connect(self, ctx):
        family, stype, proto, _, addr = ctx["addrinfo"][0]
        self.sock = socket.socket(family, stype, proto)
        self.sock.settimeout(self._remaining())
        self.sock.connect(addr)

    def tls(self, ctx):
        context = ssl.create_default_context()
        self.sock.settimeout(self._remaining())
        self.tls_sock = context.wrap_socket(self.sock, server_hostname=self.target["host"])

    def send(self, ctx):
        self.tls_sock.settimeout(self._remaining())
        request = (
            f"GET {self.target['path']} HTTP/1.1\r\n"
            f"Host: {self.target['host']}\r\n"
            f"Authorization: Bearer {self.api_key}\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n"
            "User-Agent: pi-engine-connectivity-probe\r\n\r\n")
        self.tls_sock.sendall(request.encode("ascii"))

    def first_byte(self, ctx):
        self.tls_sock.settimeout(self._remaining())
        first = self.tls_sock.recv(1)
        if not first:
            raise ConnectionError("connection closed before any response byte")
        ctx["_buffer"] = bytearray(first)

    def drain(self, ctx):
        buf = ctx["_buffer"]
        while len(buf) < BODY_CAP_BYTES:
            self.tls_sock.settimeout(self._remaining())
            chunk = self.tls_sock.recv(min(65536, BODY_CAP_BYTES - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        try:
            self.tls_sock.close()
        except OSError:
            pass
        ctx["status"] = _parse_status(bytes(buf))
        ctx["body"] = _body_info(bytes(buf), ctx.get("model_id"))


def _parse_status(raw: bytes):
    """HTTP-статус из статусной строки; None если её нет."""
    line = raw.split(b"\r\n", 1)[0]
    parts = line.split(b" ")
    if len(parts) >= 2 and parts[0].startswith(b"HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None


def _dechunk(body: bytes) -> bytes:
    """Снять chunked transfer-encoding framing. При некорректном фрейминге
    возвращает исходные байты (парсинг просто не удастся — это честно)."""
    out = bytearray()
    rest = body
    while rest:
        line_end = rest.find(b"\r\n")
        if line_end < 0:
            return bytes(body)
        size_field = rest[:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            return bytes(body)
        if size == 0:
            break
        start = line_end + 2
        out.extend(rest[start:start + size])
        rest = rest[start + size + 2:]  # пропустить данные и CRLF после них
    return bytes(out)


def _body_info(raw: bytes, model_id) -> dict:
    """Безопасная сводка по телу: объём, факт успешного JSON-парсинга и наличие
    заданного model-id. Текст тела наружу не выносится."""
    sep = raw.find(b"\r\n\r\n")
    head = raw[:sep].lower() if sep >= 0 else b""
    body = raw[sep + 4:] if sep >= 0 else b""
    capped = body[:BODY_CAP_BYTES]
    chunked = b"transfer-encoding:" in head and b"chunked" in head
    decoded = _dechunk(capped) if chunked else capped
    info = {"body_bytes_read": len(capped), "body_truncated": len(body) > BODY_CAP_BYTES,
            "chunked": chunked}
    try:
        json.loads(decoded.decode("utf-8"))
        info["json_parse_ok"] = True
    except (ValueError, UnicodeDecodeError):
        info["json_parse_ok"] = False
    if model_id:
        info["model_id_present"] = model_id.encode("utf-8") in decoded
    return info


def run_live(target, api_key, *, model_id=None, now=time.monotonic) -> dict:
    """Один каталожный GET с пофазовыми таймингами. Generation не выполняется."""
    deadline = now() + clients.REQUEST_TIMEOUT
    primitives = _SocketPrimitives(target, api_key, deadline=deadline, now=now)
    outcome = run_phases(primitives, seed={"model_id": model_id}, now=now)
    verdict = classify(outcome["phases"], failed_phase=outcome["failed_phase"],
                       status=outcome["status"])
    if outcome["body"]:
        verdict["body"] = outcome["body"]
    if outcome["failed_cause_type"]:
        verdict["failed_cause_type"] = outcome["failed_cause_type"]
    return verdict


def summarize(target, verdict, *, live, model_id=None) -> dict:
    """Сборка артефакта. Ключ и заголовки не включаются ни при каких условиях."""
    summary = {
        "kind": "connectivity_probe", "live": live,
        "backend": target["backend"], "host": target["host"], "port": target["port"],
        "path": target["path"], "model_id": model_id,
        "soft_latency_ms": SOFT_LATENCY_MS, "body_cap_bytes": BODY_CAP_BYTES,
        "overall_deadline_seconds": clients.REQUEST_TIMEOUT,
        "http_redirects": False, "billed_generation": False,
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    summary.update(verdict)
    return summary


def plan(backend: str, model_id=None) -> dict:
    """План без сети/ключа/записи."""
    target = probe_target(backend)
    return {"kind": "connectivity_probe", "live": False, "backend": backend,
            "host": target["host"], "port": target["port"], "path": target["path"],
            "model_id": model_id, "soft_latency_ms": SOFT_LATENCY_MS,
            "overall_deadline_seconds": clients.REQUEST_TIMEOUT,
            "http_redirects": False, "billed_generation": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", default="gemini", choices=sorted(clients.BACKENDS))
    parser.add_argument("--model-id", default="gemini-3.8-flash",
                        help="проверить присутствие id в каталоге (без query в URL)")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if not args.live:
        print(json.dumps(plan(args.backend, args.model_id), ensure_ascii=False, indent=2))
        return 0
    if args.output is None:
        parser.error("--live requires --output with a new private run directory")
    folder = Path(args.output)
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    runner._load_env(args.env_file)
    target = probe_target(args.backend)
    api_key = os.getenv(target["key_env"])
    if not api_key:
        parser.error(f"no API key in env {target['key_env']} for backend '{args.backend}'")
    verdict = run_live(target, api_key, model_id=args.model_id)
    summary = summarize(target, verdict, live=True, model_id=args.model_id)
    _atomic_write(folder / "connectivity-summary.json",
                  json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if verdict.get("reachable") else 2


if __name__ == "__main__":
    raise SystemExit(main())
