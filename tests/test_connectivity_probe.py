import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from piengine import clients, connectivity_probe as cp


class FakeClock:
    """Детерминированное монотонное время; фазы продвигают его сами."""
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class FakePrimitives:
    def __init__(self, clock, durations, *, fail_at=None, status=200, body=None):
        self.clock, self.durations = clock, durations
        self.fail_at, self.status, self.body = fail_at, status, body
        self.seen = {}

    def _phase(self, name, ctx):
        self.seen[name] = dict(ctx)
        self.clock.advance(self.durations.get(name, 0.0))
        if name == self.fail_at:
            raise RuntimeError("phase-specific detail that must not leak")

    def dns(self, ctx): self._phase("dns", ctx)
    def connect(self, ctx): self._phase("connect", ctx)
    def tls(self, ctx): self._phase("tls", ctx)
    def send(self, ctx): self._phase("send", ctx)
    def first_byte(self, ctx): self._phase("first_byte", ctx)

    def drain(self, ctx):
        self._phase("drain", ctx)
        ctx["status"] = self.status
        ctx["body"] = self.body if self.body is not None else {"body_bytes_read": 10}


class ProbeTargetTests(unittest.TestCase):
    def test_gemini_openai_compatible_catalog_path(self):
        target = cp.probe_target("gemini")
        self.assertEqual(target["host"], "generativelanguage.googleapis.com")
        self.assertEqual(target["port"], 443)
        self.assertEqual(target["path"], "/v1beta/openai/models")
        self.assertEqual(target["key_env"], "GEMINI_API_KEY")

    def test_openai_default_base_url_when_none(self):
        target = cp.probe_target("openai")
        self.assertEqual(target["host"], "api.openai.com")
        self.assertEqual(target["path"], "/v1/models")

    def test_unknown_backend_rejected(self):
        with self.assertRaises(ValueError):
            cp.probe_target("nope")


class ClassifyTests(unittest.TestCase):
    def test_each_transport_failure_maps_to_its_classification(self):
        for phase, expected in cp._CLASSIFICATION.items():
            verdict = cp.classify({"dns": 0.01}, failed_phase=phase, status=None)
            self.assertEqual(verdict["classification"], expected)
            self.assertFalse(verdict["reachable"])
            self.assertEqual(verdict["failed_phase"], phase)

    def test_dns_connect_tls_map_to_egress_hints(self):
        self.assertEqual(cp.classify({}, failed_phase="dns", status=None)
                         ["timeout_consistent_with"], "egress-blocked-or-dns")
        self.assertEqual(cp.classify({}, failed_phase="first_byte", status=None)
                         ["timeout_consistent_with"], "provider-or-path-latency")
        # drain-сбой не несёт timeout-подсказки: ответ уже начался.
        self.assertNotIn("timeout_consistent_with",
                         cp.classify({}, failed_phase="drain", status=None))

    def test_fast_2xx_is_reachable(self):
        verdict = cp.classify({"dns": 0.01, "first_byte": 0.2}, failed_phase=None, status=200)
        self.assertEqual(verdict["classification"], "reachable")
        self.assertTrue(verdict["reachable"])
        self.assertNotIn("timeout_consistent_with", verdict)

    def test_slow_2xx_is_flagged_consistent_with_timeout(self):
        verdict = cp.classify({"first_byte": 9.0}, failed_phase=None, status=200,
                              soft_latency_ms=8000.0)
        self.assertEqual(verdict["classification"], "slow_response")
        self.assertTrue(verdict["reachable"])
        self.assertEqual(verdict["timeout_consistent_with"], "provider-or-path-latency")

    def test_non_2xx_is_http_error_not_reachable(self):
        for status in (301, 307, 401, 429, 500, 503):
            verdict = cp.classify({"first_byte": 0.1}, failed_phase=None, status=status)
            self.assertEqual(verdict["classification"], "http_error")
            self.assertFalse(verdict["reachable"])
            self.assertEqual(verdict["http_status"], status)

    def test_completed_transport_requires_integer_status(self):
        with self.assertRaises(ValueError):
            cp.classify({"first_byte": 0.1}, failed_phase=None, status=None)

    def test_unknown_phase_rejected(self):
        with self.assertRaises(ValueError):
            cp.classify({}, failed_phase="handshake", status=None)


class RunPhasesTests(unittest.TestCase):
    def test_full_success_records_all_durations_and_status(self):
        clock = FakeClock()
        prim = FakePrimitives(clock, {"dns": 0.01, "connect": 0.02, "tls": 0.05,
                                      "send": 0.01, "first_byte": 0.30, "drain": 0.10})
        outcome = cp.run_phases(prim, now=clock)
        self.assertIsNone(outcome["failed_phase"])
        self.assertEqual(set(outcome["phases"]), set(cp.PHASES))
        self.assertAlmostEqual(outcome["phases"]["first_byte"], 0.30, places=6)
        self.assertEqual(outcome["status"], 200)

    def test_failure_stops_and_records_phase_without_leaking_detail(self):
        clock = FakeClock()
        prim = FakePrimitives(clock, {"dns": 0.01, "connect": 0.02}, fail_at="connect")
        outcome = cp.run_phases(prim, now=clock)
        self.assertEqual(outcome["failed_phase"], "connect")
        self.assertEqual(outcome["failed_cause_type"], "RuntimeError")
        self.assertIn("dns", outcome["phases"])
        self.assertNotIn("connect", outcome["phases"])  # упавшая фаза без длительности
        self.assertEqual(outcome["status"], None)
        self.assertNotIn("phase-specific detail", json.dumps(outcome))

    def test_seed_reaches_drain(self):
        clock = FakeClock()
        prim = FakePrimitives(clock, {}, body=None)
        cp.run_phases(prim, seed={"model_id": "gemini-3.8-flash"}, now=clock)
        self.assertEqual(prim.seen["drain"]["model_id"], "gemini-3.8-flash")


class BodyParsingTests(unittest.TestCase):
    def test_status_line_parsed(self):
        self.assertEqual(cp._parse_status(b"HTTP/1.1 200 OK\r\n\r\n{}"), 200)
        self.assertIsNone(cp._parse_status(b"garbage without status line"))

    def test_body_info_json_and_model_id(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" \
              b'{"data":[{"id":"models/gemini-3.8-flash"}]}'
        info = cp._body_info(raw, "gemini-3.8-flash")
        self.assertTrue(info["json_parse_ok"])
        self.assertTrue(info["model_id_present"])
        self.assertFalse(info["body_truncated"])

    def test_body_info_rejects_non_json_and_absent_model(self):
        raw = b"HTTP/1.1 200 OK\r\n\r\nnot json at all"
        info = cp._body_info(raw, "gemini-3.8-flash")
        self.assertFalse(info["json_parse_ok"])
        self.assertFalse(info["model_id_present"])

    def test_body_info_dechunks_transfer_encoding(self):
        payload = b'{"data":[{"id":"models/gemini-3.8-flash"}]}'
        chunk = b"%x\r\n%s\r\n0\r\n\r\n" % (len(payload), payload)
        raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk
        info = cp._body_info(raw, "gemini-3.8-flash")
        self.assertTrue(info["chunked"])
        self.assertTrue(info["json_parse_ok"])
        self.assertTrue(info["model_id_present"])

    def test_dechunk_on_malformed_framing_returns_input(self):
        self.assertEqual(cp._dechunk(b"not-a-hex-size\r\nbody"), b"not-a-hex-size\r\nbody")


class RunLiveTests(unittest.TestCase):
    def test_run_live_classifies_and_attaches_body(self):
        clock = FakeClock()

        def fake_factory(target, api_key, *, deadline, now):
            self.assertEqual(api_key, "secret-key")
            return FakePrimitives(clock, {"dns": 0.01, "first_byte": 0.2, "drain": 0.05},
                                  status=200, body={"body_bytes_read": 42,
                                                    "json_parse_ok": True,
                                                    "model_id_present": True})

        with patch.object(cp, "_SocketPrimitives", fake_factory):
            verdict = cp.run_live(cp.probe_target("gemini"), "secret-key",
                                  model_id="gemini-3.8-flash", now=clock)
        self.assertEqual(verdict["classification"], "reachable")
        self.assertTrue(verdict["body"]["model_id_present"])

    def test_run_live_reports_failed_phase(self):
        clock = FakeClock()

        def fake_factory(target, api_key, *, deadline, now):
            return FakePrimitives(clock, {"dns": 0.01}, fail_at="dns")

        with patch.object(cp, "_SocketPrimitives", fake_factory):
            verdict = cp.run_live(cp.probe_target("gemini"), "k", now=clock)
        self.assertEqual(verdict["classification"], "dns_failure")
        self.assertEqual(verdict["failed_cause_type"], "RuntimeError")


class SocketPrimitivesShapeTests(unittest.TestCase):
    def test_real_primitives_expose_callable_phase_methods(self):
        # Регрессия: атрибут не должен затенять одноимённый метод-фазу.
        prim = cp._SocketPrimitives(cp.probe_target("gemini"), "k",
                                    deadline=cp.time.monotonic() + 1)
        for name in cp.PHASES:
            self.assertTrue(callable(getattr(prim, name)),
                            f"phase {name!r} is not callable (shadowed by an attribute?)")

    def test_remaining_budget_raises_past_deadline(self):
        prim = cp._SocketPrimitives(cp.probe_target("gemini"), "k",
                                    deadline=cp.time.monotonic() - 1)
        with self.assertRaises(TimeoutError):
            prim._remaining()


class SummaryAndCliTests(unittest.TestCase):
    def test_summary_never_contains_key_or_headers(self):
        target = cp.probe_target("gemini")
        verdict = cp.classify({"first_byte": 0.1}, failed_phase=None, status=200)
        summary = cp.summarize(target, verdict, live=True, model_id="gemini-3.8-flash")
        blob = json.dumps(summary)
        self.assertNotIn("Authorization", blob)
        self.assertNotIn("Bearer", blob)
        self.assertNotIn("GEMINI_API_KEY", blob)
        self.assertFalse(summary["billed_generation"])
        self.assertFalse(summary["http_redirects"])

    def test_default_cli_is_plan_only(self):
        with patch.object(cp.runner, "_load_env", side_effect=AssertionError), \
             patch.object(cp, "run_live", side_effect=AssertionError), \
             contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(cp.main([]), 0)
        plan = json.loads(stream.getvalue())
        self.assertFalse(plan["live"])
        self.assertFalse(plan["billed_generation"])
        self.assertEqual(plan["host"], "generativelanguage.googleapis.com")

    def test_live_requires_output_directory(self):
        with patch.object(cp.runner, "_load_env", side_effect=AssertionError), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cp.main(["--live"])

    def test_live_writes_private_artifact_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "run"
            verdict = cp.classify({"dns": 0.01, "first_byte": 0.2, "drain": 0.05},
                                  failed_phase=None, status=200)
            with patch.object(cp.runner, "_load_env", return_value=0), \
                 patch.dict("os.environ", {"GEMINI_API_KEY": "secret-key"}), \
                 patch.object(cp, "run_live", return_value=verdict), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = cp.main(["--live", "--output", str(folder)])
            self.assertEqual(rc, 0)
            artifact = folder / "connectivity-summary.json"
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
            text = artifact.read_text()
            self.assertNotIn("secret-key", text)
            self.assertEqual(json.loads(text)["classification"], "reachable")


if __name__ == "__main__":
    unittest.main()
