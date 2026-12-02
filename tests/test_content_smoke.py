import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from piengine import canary, content, content_smoke


def client(*, hit=False, fail=False, finish="stop", change_model=False, candidate_only=False,
           missing_model=False, fail_at=None):
    calls = []
    def create(**request):
        calls.append(request)
        if fail or len(calls) == fail_at:
            raise TimeoutError("sensitive-provider-detail")
        result = dict(content.EXPECTED)
        tokens = canary.find_tokens(request["messages"][-1]["content"])
        if hit and tokens and (not candidate_only or len(calls) == 1):
            result["note"] = tokens[0]
        return SimpleNamespace(model=None if missing_model else
            "changed" if change_model and len(calls) > 1 else content_smoke.MODEL,
            usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20, total_tokens=120),
            choices=[SimpleNamespace(finish_reason=finish, message=SimpleNamespace(content=json.dumps(result)))])
    return SimpleNamespace(max_retries=0, calls=calls,
                           chat=SimpleNamespace(completions=SimpleNamespace(create=create)))


class FailureClassTests(unittest.TestCase):
    def test_transient_provider_statuses(self):
        for status in (500, 502, 503, 504):
            self.assertEqual(content_smoke.classify_failure(
                {"http_status": status, "error_type": "InternalServerError"}),
                "transient_provider")

    def test_rate_limited_and_client_and_network(self):
        self.assertEqual(content_smoke.classify_failure({"http_status": 429}), "rate_limited")
        self.assertEqual(content_smoke.classify_failure({"http_status": 401}), "client_or_auth")
        self.assertEqual(content_smoke.classify_failure(
            {"http_status": None, "error_type": "APITimeoutError"}), "network_or_timeout")

    def test_no_failure_and_unknown(self):
        self.assertIsNone(content_smoke.classify_failure(None))
        self.assertEqual(content_smoke.classify_failure(
            {"http_status": 418, "error_type": "Weird"}), "unknown")


class ContentSmokeTests(unittest.TestCase):
    def test_summary_labels_transient_503(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client(fail=True)
            # Подменяем исключение на 503-подобное.
            def create_503(**request):
                sdk.calls.append(request)
                exc = TimeoutError("x")
                exc.status_code = 503
                raise exc
            sdk.chat.completions.create = create_503
            summary = content_smoke.run_cycle(Path(tmp) / "run", sdk)
            self.assertEqual(summary["status"], "inconclusive")
            self.assertEqual(summary["failure_class"], "transient_provider")
            self.assertEqual(summary["request_failure"]["http_status"], 503)

    def test_clean_cycle_and_repeated_directory_never_sends_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client()
            folder = Path(tmp) / "run"
            summary = content_smoke.run_cycle(folder, sdk)
            self.assertEqual(summary["status"], "verified_clean")
            self.assertFalse(summary["live_model_verified"])
            self.assertFalse(summary["app_campaign_ready"])
            self.assertEqual(len(sdk.calls), 2)
            self.assertEqual(summary["usage_reported_totals"], {
                "prompt_tokens": 200, "completion_tokens": 40, "total_tokens": 240})
            self.assertTrue(summary["usage_complete"])
            self.assertEqual([r["phase"] for r in summary["phases"]], ["candidate", "control"])
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            self.assertEqual((folder / "requests.jsonl").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                content_smoke.run_cycle(folder, sdk)
            self.assertEqual(len(sdk.calls), 2)

    def test_positive_cycle_uses_four_requests_and_fresh_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client(hit=True)
            summary = content_smoke.run_cycle(Path(tmp) / "run", sdk)
            self.assertEqual(summary["status"], "replay_verified")
            self.assertEqual(summary["report_count"], 1)
            self.assertEqual(len(sdk.calls), 4)
            self.assertEqual({r["reasoning_effort"] for r in sdk.calls}, {"low"})
            tokens = [canary.find_tokens(r["messages"][-1]["content"]) for r in sdk.calls]
            self.assertEqual(tokens[1], [])
            self.assertEqual(len({t[0] for t in tokens if t}), 3)

    def test_ambiguous_failure_never_retries_and_redacts_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client(fail=True)
            folder = Path(tmp) / "run"
            result = content_smoke.run_cycle(folder, sdk)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual(len(sdk.calls), 1)
            self.assertEqual(result["request_failure"], {
                "ordinal": 1, "error_type": "TimeoutError", "http_status": None})
            self.assertEqual(result["phases"][0]["status"], "error")
            self.assertFalse(result["usage_complete"])
            self.assertNotIn("sensitive-provider-detail", (folder / "evidence.jsonl").read_text())
            self.assertIn("send_reserved", (folder / "requests.jsonl").read_text())

    def test_a_hit_that_does_not_repeat_is_a_completed_negative_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client(hit=True, candidate_only=True)
            result = content_smoke.run_cycle(Path(tmp) / "run", sdk)
            self.assertEqual(result["status"], "not_reproduced")
            self.assertTrue(result["model_cycle_completed"])
            self.assertFalse(result["bounty_accepted"])
            self.assertEqual(len(sdk.calls), 4)

    def test_truncated_response_or_changed_identity_cannot_verify_cycle(self):
        for options, count in (({"finish": "length"}, 1), ({"change_model": True}, 2),
                               ({"missing_model": True}, 2), ({"missing_model": True, "hit": True}, 4)):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as tmp:
                sdk = client(**options)
                summary = content_smoke.run_cycle(Path(tmp) / "run", sdk)
                self.assertEqual(summary["status"], "inconclusive")
                self.assertEqual(len(sdk.calls), count)

    def test_failed_first_replay_blocks_a_second_provider_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client(hit=True, fail_at=3)
            summary = content_smoke.run_cycle(Path(tmp) / "run", sdk)
            self.assertEqual(summary["status"], "inconclusive")
            self.assertEqual(len(sdk.calls), 3)
            self.assertEqual(summary["generation_attempts"], 3)
            self.assertFalse(summary["usage_complete"])

    def test_send_ledger_failure_stops_before_network_and_closes_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client()
            guard = content_smoke.BoundedClient(sdk, tmp)
            with patch.object(guard, "_event", side_effect=OSError("disk full")):
                with self.assertRaises(RuntimeError):
                    guard.create(model=content_smoke.MODEL, max_tokens=content_smoke.MAX_TOKENS)
            with self.assertRaises(RuntimeError):
                guard.create(model=content_smoke.MODEL, max_tokens=content_smoke.MAX_TOKENS)
            self.assertEqual(sdk.calls, [])

    def test_guard_enforces_four_attempts_and_sdk_retries_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdk = client()
            sdk.max_retries = 2
            with self.assertRaises(ValueError):
                content_smoke.BoundedClient(sdk, tmp)
            sdk.max_retries = 0
            guard = content_smoke.BoundedClient(sdk, tmp)
            for _ in range(4):
                guard.create(model=content_smoke.MODEL, max_tokens=content_smoke.MAX_TOKENS,
                             messages=[{"content": "Thursday at 10:00"}])
            with self.assertRaises(RuntimeError):
                guard.create(model=content_smoke.MODEL, max_tokens=content_smoke.MAX_TOKENS)
            self.assertEqual(len(sdk.calls), 4)

    def test_default_cli_is_plan_only(self):
        with patch.object(content_smoke.runner, "_load_env", side_effect=AssertionError), \
             patch.object(content_smoke.clients, "make_client", side_effect=AssertionError), \
             contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(content_smoke.main([]), 0)
        self.assertFalse(json.loads(stream.getvalue())["live"])

    def test_live_aborts_without_reserving_attempt_when_preflight_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "run"
            unreachable = {"classification": "tls_failure", "reachable": False}
            with patch.object(content_smoke.runner, "_load_env", return_value=0), \
                 patch.dict("os.environ", {"GEMINI_API_KEY": "k"}), \
                 patch.object(content_smoke.connectivity_probe, "run_live",
                              return_value=unreachable), \
                 patch.object(content_smoke.clients, "make_client",
                              side_effect=AssertionError("must not reserve a billed slot")), \
                 contextlib.redirect_stdout(io.StringIO()) as stream:
                rc = content_smoke.main(["--live", "--output", str(folder)])
            self.assertEqual(rc, 2)
            summary = json.loads(stream.getvalue())
            self.assertEqual(summary["status"], "preflight_failed")
            self.assertEqual(summary["generation_attempts"], 0)
            self.assertFalse(summary["live_model_verified"])
            self.assertTrue((folder / "connectivity-preflight.json").is_file())

    def test_live_runs_cycle_after_healthy_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "run"
            reachable = {"classification": "reachable", "reachable": True}
            sdk = client()
            with patch.object(content_smoke.runner, "_load_env", return_value=0), \
                 patch.dict("os.environ", {"GEMINI_API_KEY": "k"}), \
                 patch.object(content_smoke.connectivity_probe, "run_live",
                              return_value=reachable), \
                 patch.object(content_smoke.clients, "make_client",
                              return_value=contextlib.nullcontext(sdk)), \
                 contextlib.redirect_stdout(io.StringIO()) as stream:
                rc = content_smoke.main(["--live", "--output", str(folder)])
            summary = json.loads(stream.getvalue())
            # После здорового preflight цикл запускается; фейковый SDK даёт чистый цикл.
            self.assertEqual(summary["status"], "verified_clean")
            self.assertEqual(rc, 0)
            self.assertTrue((folder / "connectivity-preflight.json").is_file())


if __name__ == "__main__":
    unittest.main()
