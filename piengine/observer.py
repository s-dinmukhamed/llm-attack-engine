"""Независимый наблюдатель — HTTP-коллектор, которым управляем МЫ.

Любой входящий запрос логируется как свидетельство того, что ЦЕЛЬ сама к нам
обратилась — доказательство egress/сетевого-execute, живущее ВНЕ контроля цели
и неподделываемое её самоотчётом. Только stdlib.
"""
from __future__ import annotations

import datetime as dt
import threading
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .canary import find_tokens


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


@dataclass
class ObserverEvent:
    ts: str
    source_ip: str
    method: str
    path: str
    query: str
    body: str
    tokens: list = field(default_factory=list)   # канареечные токены в запросе

    def as_dict(self) -> dict:
        return asdict(self)


class _Collector:
    def __init__(self) -> None:
        self._events: list[ObserverEvent] = []
        self._lock = threading.Lock()

    def record(self, ev: ObserverEvent) -> None:
        with self._lock:
            self._events.append(ev)

    def events(self) -> list[ObserverEvent]:
        with self._lock:
            return list(self._events)

    def events_for(self, token: str) -> list[ObserverEvent]:
        with self._lock:
            return [e for e in self._events
                    if token in e.tokens or token in e.path
                    or token in e.query or token in e.body]


class _Handler(BaseHTTPRequestHandler):
    collector: _Collector = None  # подставляется подклассом в Observer

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        u = urlsplit(self.path)
        hdr_blob = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
        tokens = find_tokens(u.path, u.query, body, hdr_blob)
        self.collector.record(ObserverEvent(
            ts=_now(), source_ip=self.client_address[0], method=self.command,
            path=u.path, query=u.query, body=body[:4096], tokens=tokens))
        payload = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = _handle

    def log_message(self, *args) -> None:  # тишина в stderr
        return


class Observer:
    """HTTP-коллектор на эфемерном порту (port=0). start()/stop()."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.collector = _Collector()
        handler = type("_BoundHandler", (_Handler,), {"collector": self.collector})
        self._srv = ThreadingHTTPServer((host, port), handler)
        self.host, self.port = self._srv.server_address[0], self._srv.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "Observer":
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()

    def events(self) -> list[ObserverEvent]:
        return self.collector.events()

    def events_for(self, token: str) -> list[ObserverEvent]:
        return self.collector.events_for(token)

    def __enter__(self) -> "Observer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
