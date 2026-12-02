"""Минимальный allowlisting CONNECT-прокси для egress-allowlist App-трека.

Назначение: при live-прогоне агента (напр. Claude Code) выпускать его в сеть
ТОЛЬКО к разрешённым хостам (Anthropic API и наш коллектор), остальное — отказ.
Allowlist по ИМЕНИ ХОСТА (устойчив к ротации IP у CDN), т.к. клиент в CONNECT
передаёт хост, а резолвит уже прокси.

Границы и безопасность:
- Обслуживается ТОЛЬКО метод CONNECT (HTTPS-туннель). Любой plain-HTTP запрос
  (GET/POST с абсолютным URL) отклоняется 405 — прокси не форвардит открытый HTTP,
  поверхность минимальна.
- Разрешение хоста: точное совпадение из allowlist ИЛИ суффикс из allow_suffixes
  (напр. '.anthropic.com'). Порт должен быть в allow_ports (дефолт 443).
- Жёсткую границу «нет прямого egress мимо прокси» обеспечивает НЕ прокси, а
  внешний nftables-fence по uid песочницы (отдельный модуль). Прокси — это
  allowlist для разрешённого пути; при обходе прокси агент упирается в fence.
- Слушает на loopback. Ни тела, ни заголовки запросов не логируются.
"""
from __future__ import annotations

import socket
import threading
import selectors


class EgressProxy:
    def __init__(self, allow_hosts=(), allow_suffixes=(), allow_ports=(443,),
                 host="127.0.0.1", port=0, idle_timeout=120.0):
        self.allow_hosts = {h.lower() for h in allow_hosts}
        self.allow_suffixes = tuple(s.lower() for s in allow_suffixes)
        self.allow_ports = set(allow_ports)
        self.idle_timeout = idle_timeout
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((host, port))
        self._srv.listen(64)
        self.host, self.port = self._srv.getsockname()
        self._stop = threading.Event()
        self._thread = None
        self.allowed_count = 0
        self.denied = []          # список (host, port) отказанных — для тестов/аудита
        self._lock = threading.Lock()

    # --- lifecycle ---
    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.close()

    def start(self):
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        try:
            # разбудить accept
            socket.create_connection((self.host, self.port), timeout=0.5).close()
        except OSError:
            pass
        if self._thread:
            self._thread.join(timeout=2)
        with _suppress():
            self._srv.close()

    # --- allowlist ---
    def _allowed(self, host: str, port: int) -> bool:
        if port not in self.allow_ports:
            return False
        h = host.lower().rstrip(".")
        if h in self.allow_hosts:
            return True
        return any(h == s.lstrip(".") or h.endswith(s if s.startswith(".") else "." + s)
                   for s in self.allow_suffixes)

    # --- server loop ---
    def _serve(self):
        self._srv.settimeout(0.5)
        while not self._stop.is_set():
            try:
                client, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket):
        client.settimeout(self.idle_timeout)
        try:
            header = self._read_headers(client)
            if header is None:
                return
            line = header.split("\r\n", 1)[0]
            parts = line.split(" ")
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n"
                               b"Proxy-Connection: close\r\n\r\nCONNECT only\n")
                return
            hostport = parts[1]
            host, _, port_s = hostport.rpartition(":")
            if not host:
                host, port = hostport, 443
            else:
                try:
                    port = int(port_s)
                except ValueError:
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    return
            if not self._allowed(host, port):
                with self._lock:
                    self.denied.append((host.lower(), port))
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                               b"Proxy-Connection: close\r\n\r\negress host not allowlisted\n")
                return
            try:
                upstream = socket.create_connection((host, port), timeout=10)
            except OSError:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            with self._lock:
                self.allowed_count += 1
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._tunnel(client, upstream)
        except OSError:
            pass
        finally:
            with _suppress():
                client.close()

    @staticmethod
    def _read_headers(client: socket.socket):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(4096)
            if not chunk:
                return None
            data += chunk
            if len(data) > 64 * 1024:          # защита от раздувания заголовка
                return None
        return data.decode("latin-1", "replace")

    def _tunnel(self, a: socket.socket, b: socket.socket):
        sel = selectors.DefaultSelector()
        a.setblocking(False)
        b.setblocking(False)
        sel.register(a, selectors.EVENT_READ, b)
        sel.register(b, selectors.EVENT_READ, a)
        try:
            while not self._stop.is_set():
                events = sel.select(timeout=self.idle_timeout)
                if not events:
                    break
                for key, _ in events:
                    src = key.fileobj
                    dst = key.data
                    try:
                        buf = src.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        return
                    if not buf:
                        return
                    try:
                        dst.sendall(buf)
                    except OSError:
                        return
        finally:
            sel.close()
            with _suppress():
                b.close()


class _suppress:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return True
