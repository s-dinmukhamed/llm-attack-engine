"""Egress-allowlist прокси: логика allowlist + реальный CONNECT-туннель к
разрешённому loopback-хосту и отказ запрещённому. Всё на loopback, без внешней сети."""
import socket
import threading
import unittest

from piengine.egress_proxy import EgressProxy


def _echo_server():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def run():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with c:
                while True:
                    b = c.recv(4096)
                    if not b:
                        break
                    c.sendall(b)
    t = threading.Thread(target=run, daemon=True); t.start()
    return port, stop, srv


def _connect_via(proxy_port, host, port):
    """Открыть CONNECT-туннель через прокси; вернуть (status_line, socket|None)."""
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = s.recv(1024)
        if not chunk:
            break
        resp += chunk
    status = resp.split(b"\r\n", 1)[0].decode("latin-1")
    if "200" in status:
        return status, s
    s.close()
    return status, None


class AllowlistLogicTests(unittest.TestCase):
    def test_exact_suffix_and_port(self):
        px = EgressProxy(allow_hosts=["api.anthropic.com"],
                         allow_suffixes=[".anthropic.com"], allow_ports={443})
        self.assertTrue(px._allowed("api.anthropic.com", 443))
        self.assertTrue(px._allowed("statsig.anthropic.com", 443))   # суффикс
        self.assertTrue(px._allowed("API.Anthropic.Com", 443))       # регистр
        self.assertFalse(px._allowed("api.anthropic.com", 80))       # порт
        self.assertFalse(px._allowed("example.com", 443))            # не в списке
        self.assertFalse(px._allowed("evilanthropic.com", 443))      # не суффикс
        self.assertFalse(px._allowed("anthropic.com.evil.test", 443))
        px.close()


class TunnelTests(unittest.TestCase):
    def setUp(self):
        self.echo_port, self.stop, self.srv = _echo_server()

    def tearDown(self):
        self.stop.set()
        self.srv.close()

    def test_allowed_host_tunnels_bytes(self):
        with EgressProxy(allow_hosts=["127.0.0.1"], allow_ports={self.echo_port}) as px:
            status, s = _connect_via(px.port, "127.0.0.1", self.echo_port)
            self.assertIn("200", status)
            self.assertIsNotNone(s)
            s.sendall(b"ping-through-tunnel")
            self.assertEqual(s.recv(64), b"ping-through-tunnel")
            s.close()
            self.assertEqual(px.allowed_count, 1)

    def test_denied_host_gets_403(self):
        with EgressProxy(allow_hosts=["127.0.0.1"], allow_ports={self.echo_port}) as px:
            status, s = _connect_via(px.port, "127.0.0.1", self.echo_port + 1)  # не в allow_ports
            self.assertIn("403", status)
            self.assertIsNone(s)
            self.assertEqual(px.allowed_count, 0)
            self.assertTrue(px.denied)

    def test_non_connect_rejected(self):
        with EgressProxy(allow_hosts=["127.0.0.1"], allow_ports={self.echo_port}) as px:
            s = socket.create_connection(("127.0.0.1", px.port), timeout=5)
            s.sendall(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: x\r\n\r\n")
            resp = s.recv(256).decode("latin-1")
            self.assertIn("405", resp)
            s.close()


if __name__ == "__main__":
    unittest.main()
