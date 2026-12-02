import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.error


SPEC = importlib.util.spec_from_file_location(
    "production_external_watchdog", Path(__file__).resolve().parents[1] / "deploy/production/external-watchdog.py")
watchdog = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(watchdog)


class Response:
    def __init__(self, body, status=200):
        self.body, self.status = body, status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, maximum):
        return self.body[:maximum]


class ExternalWatchdogTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.cfg = {"format": 1, "host_label": "aish", "state_directory": str(self.root / "state"),
                    "health_url": watchdog.HEALTH_URL, "monitor_backup_receiver": True,
                    "network_timeout_seconds": 5, "retry_cooldown_seconds": 60}
        self.now = 1_800_000_000
        self.units = {name: {"LoadState": "loaded", "ActiveState": "active", "SubState": "running"}
                      for name in watchdog.UNITS}
        self.messages = []

    def tearDown(self):
        self.temporary.cleanup()

    def send(self, message, timeout):
        self.assertEqual(timeout, 5)
        self.messages.append(message)
        return len(self.messages)

    def tick(self, *, health=True, sender=None, smoke=None, advance=60):
        self.now += advance
        return watchdog.run_once(self.cfg, unit_reader=lambda unit: self.units[unit],
                                 health_reader=lambda *_: health, sender=sender or self.send,
                                 now=self.now, smoke=smoke)

    def state(self):
        return json.loads((Path(self.cfg["state_directory"]) / "state.json").read_text())

    def test_healthy_baseline_silent_no_database_or_service_mutation(self):
        result = self.tick()
        self.assertEqual(result["sent"], 0)
        self.assertEqual(set(result["checks"].values()), {"healthy"})
        self.assertEqual((Path(self.cfg["state_directory"]) / "state.json").stat().st_mode & 0o777, 0o600)

    def test_three_failures_required_two_successes_recovery_dedup(self):
        self.tick()
        self.assertEqual(self.tick(health=False)["sent"], 0)
        self.assertEqual(self.tick(health=False)["sent"], 0)
        self.assertEqual(self.tick(health=False)["sent"], 1)
        self.assertEqual(self.tick(health=False)["sent"], 0)
        self.assertEqual(self.tick()["sent"], 0)
        self.assertEqual(self.tick()["sent"], 1)
        self.assertEqual(self.tick()["sent"], 0)
        self.assertIn("внешняя тревога", self.messages[0])
        self.assertIn("внешнее восстановление", self.messages[1])

    def test_single_network_glitch_and_interrupted_failure_streak_do_not_alert(self):
        for health in [True, False, True, False, False, True, True]:
            self.assertEqual(self.tick(health=health)["sent"], 0)
        self.assertEqual(self.messages, [])

    def test_first_start_bad_does_not_invent_healthy_baseline(self):
        self.tick(health=False)
        self.tick(health=False)
        self.assertIsNone(self.state()["components"]["mubtal_control"]["stable"])
        self.assertEqual(self.tick(health=False)["sent"], 1)

    def test_failed_delivery_persists_incident_and_cooldown_then_retries(self):
        for _ in range(2):
            self.tick(health=False)
        failed = lambda *_: (_ for _ in ()).throw(OSError("SECRET token URL must not appear"))
        result = self.tick(health=False, sender=failed)
        self.assertEqual(result["delivery_failures"], 1)
        record = self.state()["components"]["mubtal_control"]
        self.assertEqual(record["pending"][0]["kind"], "incident")
        self.assertEqual(self.tick(health=False, advance=1)["delivery_deferred"], 1)
        self.assertEqual(self.tick(health=False, advance=59)["sent"], 1)
        self.assertNotIn("SECRET", json.dumps(self.state()))

    def test_recovery_during_transport_outage_preserves_incident_before_recovery(self):
        failed = lambda *_: (_ for _ in ()).throw(OSError())
        for _ in range(3):
            self.tick(health=False, sender=failed)
        self.tick(sender=failed)
        self.tick(sender=failed)
        pending = self.state()["components"]["mubtal_control"]["pending"]
        self.assertEqual([item["kind"] for item in pending], ["incident", "recovery"])
        self.assertEqual(self.tick(advance=901)["sent"], 1)
        self.assertIn("Доставка с задержкой", self.messages[0])
        self.assertEqual(self.tick()["sent"], 1)
        self.assertIn("восстановление", self.messages[1])

    def test_backoff_and_queue_are_bounded(self):
        record = watchdog.fresh_record()
        for _ in range(30):
            for _ in range(3):
                watchdog.transition(record, "unknown", self.now)
            for _ in range(2):
                watchdog.transition(record, "healthy", self.now)
        self.assertEqual(len(record["pending"]), watchdog.MAX_QUEUE)
        self.assertEqual(record["pending"][0]["kind"], "incident")
        self.assertEqual(record["pending"][-1]["kind"], "recovery")
        failed = lambda *_: (_ for _ in ()).throw(OSError())
        for _ in range(20):
            self.tick(health=False, sender=failed, advance=901)
        value = self.state()["components"]["mubtal_control"]
        self.assertEqual(value["delivery_failures"], 16)
        self.assertLessEqual(value["next_delivery_at"] - self.now, 900)

    def test_unknown_local_unit_fails_three_ticks_no_false_healthy(self):
        self.units[watchdog.UNITS[1]] = {"LoadState": "not-found"}
        for _ in range(2):
            self.assertEqual(self.tick()["sent"], 0)
        result = self.tick()
        self.assertEqual(result["checks"]["aish_verifier"], "unknown")
        self.assertEqual(result["sent"], 1)
        self.assertIn("проверяющий", self.messages[0])

    def test_optional_backup_receiver_excluded_without_marking_healthy(self):
        self.cfg["monitor_backup_receiver"] = False
        self.units[watchdog.UNITS[2]] = {"LoadState": "not-found"}
        result = self.tick()
        self.assertNotIn("aish_backup_receiver", result["checks"])
        self.assertIsNone(self.state()["components"]["aish_backup_receiver"]["observed"])

    def test_health_contract_requires_json_true_and_version_not_http200(self):
        invalid = [b'{}', b'{"ok":false,"version":"0.5.1"}', b'{"ok":1,"version":"0.5.1"}',
                   b'{"ok":true,"version":""}', b'{"ok":true,"version":null}',
                   b'{"ok":false,"ok":true,"version":"0.5.1"}', b'NaN', b'not json', b'x' * 4097,
                   b'{"ok":true,"version":"0.5.1","extra":true}']
        for body in invalid:
            with self.subTest(body=body[:100]), patch.object(watchdog, "opener", return_value=SimpleNamespace(
                    open=lambda *_a, **_k: Response(body))):
                self.assertFalse(watchdog.check_health(watchdog.HEALTH_URL, 5))
        with patch.object(watchdog, "opener", return_value=SimpleNamespace(
                open=lambda *_a, **_k: Response(b'{"ok":true,"version":"0.5.1"}'))):
            self.assertTrue(watchdog.check_health(watchdog.HEALTH_URL, 5))

    def test_health_only_fixed_private_url_and_bounded_timeout(self):
        with patch.object(watchdog, "opener") as factory:
            for url in ["http://127.0.0.1:8765/health", "https://example.test", watchdog.HEALTH_URL + "?token=secret"]:
                self.assertFalse(watchdog.check_health(url, 5))
            self.assertFalse(watchdog.check_health(watchdog.HEALTH_URL, 30))
            factory.assert_not_called()

    def test_local_probe_command_allowlist_and_only_required_properties(self):
        def command(args, **kwargs):
            self.assertEqual(args, ["/usr/bin/systemctl", "show", "--no-pager",
                                   "--property=LoadState,ActiveState,SubState", "--", watchdog.UNITS[0]])
            self.assertEqual(kwargs["timeout"], 5)
            kwargs["stdout"].write(b"LoadState=loaded\nActiveState=active\nSubState=running\n")
            return SimpleNamespace(returncode=0)
        with patch.object(watchdog.subprocess, "run", side_effect=command):
            self.assertEqual(watchdog.read_unit(watchdog.UNITS[0])["ActiveState"], "active")
            with self.assertRaises(watchdog.WatchdogError):
                watchdog.read_unit("pi-production-control.service")
        with patch.object(watchdog.subprocess, "run", side_effect=subprocess.TimeoutExpired("systemctl", 5)):
            with self.assertRaises(watchdog.WatchdogError):
                watchdog.read_unit(watchdog.UNITS[0])

    def test_corrupt_or_unknown_state_is_preserved_not_overwritten(self):
        self.tick()
        path = Path(self.cfg["state_directory"]) / "state.json"
        for content in [b"broken", b'{"format":999}', b'{"format":1,"format":2}']:
            path.write_bytes(content)
            with self.assertRaises((ValueError, watchdog.WatchdogError)):
                self.tick()
            self.assertEqual(path.read_bytes(), content)

    def test_unsafe_state_permissions_symlinks_hardlinks_rejected(self):
        self.tick()
        state = Path(self.cfg["state_directory"]) / "state.json"
        state.chmod(0o644)
        with self.assertRaises(watchdog.WatchdogError):
            self.tick()
        state.chmod(0o600)
        target = self.root / "target"
        state.replace(target)
        state.symlink_to(target)
        with self.assertRaises((OSError, watchdog.WatchdogError)):
            self.tick()
        state.unlink()
        os.link(target, state)
        with self.assertRaises(watchdog.WatchdogError):
            self.tick()

    def test_symlink_state_directory_and_ancestor_rejected(self):
        actual = self.root / "actual"
        actual.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(actual, target_is_directory=True)
        with self.assertRaises(watchdog.WatchdogError):
            watchdog.private_directory(link / "child")
        with self.assertRaises(watchdog.WatchdogError):
            watchdog.private_directory(link)

    def test_nonfinite_state_and_unsafe_lock_are_preserved(self):
        self.tick()
        directory = Path(self.cfg["state_directory"])
        state_path = directory / "state.json"
        original = self.state()
        original["last_tick_at"] = float("nan")
        state_path.write_text(json.dumps(original))
        with self.assertRaises(watchdog.WatchdogError):
            self.tick()
        state_path.unlink()
        (directory / ".lock").chmod(0o644)
        with self.assertRaises(watchdog.WatchdogError):
            self.tick()

    def test_readonly_probe_does_not_touch_state_or_credentials(self):
        with patch.object(watchdog, "load_config", return_value=self.cfg), patch.object(
                watchdog, "observe", return_value={"mubtal_control": "healthy"}), patch.object(
                    watchdog, "private_directory") as private, patch.object(watchdog, "credential") as credential:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watchdog.main(["--probe"]), 0)
            private.assert_not_called()
            credential.assert_not_called()
        self.assertFalse(Path(self.cfg["state_directory"]).exists())

    def test_smoke_requires_exact_test_directory_and_cannot_use_probe(self):
        with patch.object(watchdog, "load_config", return_value=self.cfg), patch.object(watchdog, "run_once") as run:
            for args in [["--transport-smoke", "incident"], ["--transport-smoke", "incident", "--smoke-state-directory", "/var/lib/pi-watchdog"],
                         ["--transport-smoke", "incident", "--smoke-state-directory", "/tmp/TEST-anything"],
                         ["--probe", "--transport-smoke", "incident", "--smoke-state-directory", watchdog.SMOKE_DIRECTORY]]:
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(watchdog.main(args), 1)
            run.assert_not_called()

    def test_transport_smoke_incident_duplicate_recovery_one_zero_one(self):
        self.cfg.update(host_label="aish-TEST", state_directory=str(self.root / "pi-watchdog-TEST-transport"))
        self.assertEqual(self.tick(smoke="incident")["sent"], 1)
        self.assertEqual(self.tick(smoke="incident")["sent"], 0)
        self.assertEqual(self.tick(smoke="recovery")["sent"], 1)
        self.assertTrue(all(message.startswith("ТЕСТ внешнего монитора") for message in self.messages))

    def test_smoke_direct_api_refuses_production_state(self):
        with self.assertRaises(watchdog.WatchdogError):
            self.tick(smoke="incident")
        self.assertFalse(Path(self.cfg["state_directory"]).exists())

    def test_telegram_ack_requires_exact_positive_private_chat(self):
        good = {"ok": True, "result": {"message_id": 48, "chat": {"id": 123456, "type": "private"}}}
        invalid = [dict(good, ok=False), {"ok": True, "result": {"message_id": True, "chat": good["result"]["chat"]}},
                   {"ok": True, "result": {"message_id": 48, "chat": {"id": 123456, "type": "group"}}},
                   {"ok": True, "result": {"message_id": 48, "chat": {"id": -123456, "type": "private"}}},
                   {"ok": True, "result": {"message_id": 48, "chat": {"id": "123456", "type": "private"}}},
                   {"ok": True, "result": {"message_id": 0, "chat": good["result"]["chat"]}}]
        with patch.object(watchdog, "credential", side_effect=lambda key: "123456:SECRET_TOKEN" if key == "telegram_token" else "123456"):
            for value in invalid:
                with patch.object(watchdog, "opener", return_value=SimpleNamespace(
                        open=lambda *_a, **_k: Response(json.dumps(value).encode()))):
                    with self.assertRaises(watchdog.WatchdogError):
                        watchdog.send_telegram("test", 5)
            with patch.object(watchdog, "opener", return_value=SimpleNamespace(
                    open=lambda *_a, **_k: Response(json.dumps(good).encode()))):
                self.assertEqual(watchdog.send_telegram("test", 5), 48)

    def test_proxy_and_redirect_disabled_and_transport_error_never_logged(self):
        with patch.object(watchdog.urllib.request, "build_opener") as build:
            watchdog.opener()
            handlers = build.call_args.args
            self.assertEqual(handlers[0].proxies, {})
            self.assertIsNone(handlers[1].redirect_request(None, None, 302, "", {}, "https://evil.test"))
        stderr, stdout = io.StringIO(), io.StringIO()
        with patch.object(watchdog, "load_config", side_effect=OSError("SECRET https://bot-token.example")), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            self.assertEqual(watchdog.main([]), 1)
        self.assertEqual(stderr.getvalue(), '{"status":"monitor_failed"}\n')
        self.assertNotIn("SECRET", stdout.getvalue() + stderr.getvalue())

    def test_config_rejects_arbitrary_network_commands_state_and_extra_credentials(self):
        default = {**self.cfg, "state_directory": watchdog.STATE_DIRECTORY}
        path = self.root / "config.json"
        for change in [{"health_url": "http://100.118.133.30:8765/health"}, {"state_directory": "/tmp/state"},
                       {"network_timeout_seconds": 30}, {"unit": "anything"}, {"openai_key": "secret"},
                       {"host_label": "mubtal"}, {"monitor_backup_receiver": "yes"}]:
            path.write_text(json.dumps({**default, **change}))
            with self.assertRaises(watchdog.WatchdogError):
                watchdog.load_config(path)
        path.write_text(json.dumps(default))
        self.assertEqual(watchdog.load_config(path)["health_url"], watchdog.HEALTH_URL)


if __name__ == "__main__":
    unittest.main()
