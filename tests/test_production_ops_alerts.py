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
    "production_ops_alerts", Path(__file__).resolve().parents[1] / "deploy/production/ops-alerts.py")
alerts = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(alerts)


class Response:
    def __init__(self, body, status=200):
        self.body, self.status = body, status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, maximum):
        return self.body[:maximum]


class OpsAlertsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.cfg = {"format": 1, "host_label": "mubtal", "state_directory": str(self.root / "state"),
                    "health_url": "http://100.95.237.109:8765/health", "backup_max_age_seconds": 108000,
                    "control_grace_seconds": 90, "network_timeout_seconds": 8}
        self.now, self.mono = 1_800_000_000.0, 200_000.0
        self.units = {
            alerts.UNITS[0]: self.unit(ActiveState="active", SubState="running"),
            alerts.UNITS[1]: self.unit(),
            alerts.UNITS[2]: {"LoadState": "loaded", "ActiveState": "active", "SubState": "waiting",
                             "UnitFileState": "enabled"}}
        self.messages = []

    def tearDown(self):
        self.temporary.cleanup()

    def unit(self, **kwargs):
        value = {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "UnitFileState": "static",
                 "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
                 "ExecMainExitTimestampMonotonic": str(int((self.mono - 3600) * 1_000_000)),
                 "InactiveExitTimestampMonotonic": str(int((self.mono - 4000) * 1_000_000)),
                 "InactiveEnterTimestampMonotonic": str(int((self.mono - 3600) * 1_000_000))}
        return {**value, **kwargs}

    def send(self, text, timeout):
        self.assertEqual(timeout, 8)
        self.messages.append(text)
        return len(self.messages)

    def tick(self, *, health=True, sender=None, smoke=None, advance=0):
        return alerts.run_once(self.cfg, unit_reader=lambda name: self.units[name],
                               health_reader=lambda *_: health, sender=sender or self.send,
                               now=self.now + advance, monotonic=self.mono + advance, smoke=smoke)

    def state(self):
        return json.loads((Path(self.cfg["state_directory"]) / "state.json").read_text())

    def test_healthy_baseline_silent_and_persists_backup_success(self):
        result = self.tick()
        self.assertEqual(result["sent"], 0)
        self.assertEqual(set(result["checks"].values()), {"healthy"})
        self.assertEqual(self.state()["backup_last_success_at"], self.now - 3600)
        self.assertEqual((Path(self.cfg["state_directory"]) / "state.json").stat().st_mode & 0o777, 0o600)

    def test_controller_failed_dedup_and_recovery(self):
        self.tick()
        self.units[alerts.UNITS[0]]["ActiveState"] = "failed"
        self.assertEqual(self.tick()["sent"], 1)
        self.assertEqual(self.tick()["sent"], 0)
        self.units[alerts.UNITS[0]]["ActiveState"] = "active"
        self.assertEqual(self.tick()["sent"], 1)
        self.assertIn("восстановление", self.messages[-1])
        self.assertEqual(self.state()["components"]["control"]["message_id"], 2)

    def test_active_controller_failed_health_alerts(self):
        result = self.tick(health=False)
        self.assertEqual(result["checks"]["control"], "health_unavailable")
        self.assertEqual(result["sent"], 1)

    def test_startup_and_inactive_grace_is_bounded(self):
        control = self.units[alerts.UNITS[0]]
        control["InactiveExitTimestampMonotonic"] = str(int((self.mono - 10) * 1_000_000))
        self.assertEqual(self.tick(health=False)["checks"]["control"], "pending")
        self.assertEqual(self.tick(health=False, advance=91)["checks"]["control"], "health_unavailable")
        control.update(ActiveState="inactive", SubState="dead",
                       InactiveEnterTimestampMonotonic=str(int((self.mono - 1) * 1_000_000)))
        self.assertEqual(self.tick()["checks"]["control"], "pending")
        self.assertEqual(self.tick(advance=91)["checks"]["control"], "service_down")

    def test_failed_transport_retries_and_delivered_only_after_ack(self):
        self.units[alerts.UNITS[0]]["ActiveState"] = "failed"
        def reject(*_):
            raise RuntimeError("secret URL must never be persisted")
        first = self.tick(sender=reject)
        self.assertEqual(first["delivery_failures"], 1)
        self.assertIsNone(self.state()["components"]["control"]["delivered"])
        self.assertNotIn("secret", json.dumps(self.state()))
        self.assertEqual(self.tick()["sent"], 1)
        self.assertEqual(self.tick()["sent"], 0)

    def test_incident_survives_failed_transport_then_recovery(self):
        self.tick()
        self.units[alerts.UNITS[0]]["ActiveState"] = "failed"
        self.tick(sender=lambda *_: None)
        self.units[alerts.UNITS[0]]["ActiveState"] = "active"
        self.tick()
        self.assertIn("аварийное", self.messages[-1])
        self.assertIn("Доставка с задержкой. Последняя проверка: состояние восстановилось", self.messages[-1])
        self.assertEqual(self.state()["components"]["control"]["pending"], ["healthy"])
        self.tick()
        self.assertIn("восстановление", self.messages[-1])

    def test_pending_transition_storage_is_bounded(self):
        self.tick()
        for index in range(40):
            self.units[alerts.UNITS[0]]["ActiveState"] = "failed" if index % 2 == 0 else "active"
            self.tick(sender=lambda *_: None)
        self.assertEqual(len(self.state()["components"]["control"]["pending"]), 16)

    def test_backup_failed_overrides_recent_success(self):
        self.tick()
        self.units[alerts.UNITS[1]].update(ActiveState="failed", SubState="failed", Result="exit-code", ExecMainStatus="1")
        result = self.tick()
        self.assertEqual(result["checks"]["backup"], "service_failed")
        self.assertEqual(result["sent"], 1)

    def test_backup_stale_and_no_observed_success(self):
        backup = self.units[alerts.UNITS[1]]
        backup["ExecMainExitTimestampMonotonic"] = str(int((self.mono - 108001) * 1_000_000))
        self.assertEqual(self.tick()["checks"]["backup"], "stale")
        self.cfg["state_directory"] = str(self.root / "fresh")
        backup["ExecMainExitTimestampMonotonic"] = "0"
        self.assertEqual(self.tick()["checks"]["backup"], "no_observed_success")

    def test_reboot_retains_success_but_never_refreshes_from_start_time(self):
        self.tick()
        self.mono = 100
        self.units[alerts.UNITS[1]].update(ExecMainExitTimestampMonotonic="0", ExecMainCode="0",
                                         InactiveExitTimestampMonotonic="99000000")
        self.assertEqual(self.tick()["checks"]["backup"], "healthy")
        self.assertEqual(self.state()["backup_last_success_at"], self.now - 3600)

    def test_running_backup_does_not_hide_stale_previous_success(self):
        self.tick()
        self.units[alerts.UNITS[1]].update(ActiveState="activating", SubState="start", ExecMainExitTimestampMonotonic="0")
        self.assertEqual(self.tick(advance=108001)["checks"]["backup"], "stale")

    def test_future_monotonic_timestamp_is_unknown(self):
        self.units[alerts.UNITS[1]]["ExecMainExitTimestampMonotonic"] = str(int((self.mono + 20) * 1_000_000))
        self.assertEqual(self.tick()["checks"]["backup"], "unknown")

    def test_timer_disabled_and_missing_unit_are_alerted(self):
        self.units[alerts.UNITS[2]]["UnitFileState"] = "disabled"
        self.assertEqual(self.tick()["checks"]["backup_timer"], "disabled_or_inactive")
        self.units[alerts.UNITS[2]]["LoadState"] = "not-found"
        self.assertEqual(self.tick()["checks"]["backup_timer"], "unknown")

    def test_read_unit_accepts_real_timer_property_subset_and_rejects_missing_base(self):
        def run(_argv, **kwargs):
            kwargs["stdout"].write(b"LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\n")
            return SimpleNamespace(returncode=0)
        with patch.object(alerts.subprocess, "run", side_effect=run):
            self.assertEqual(alerts.read_unit(alerts.UNITS[2])["SubState"], "waiting")
            with self.assertRaises(alerts.OpsError):
                alerts.read_unit(alerts.UNITS[1])
        with self.assertRaises(alerts.OpsError):
            alerts.read_unit("arbitrary.service")

    def test_read_unit_failure_is_unknown_not_healthy(self):
        with patch.object(alerts.subprocess, "run", side_effect=subprocess.TimeoutExpired("systemctl", 4)):
            with self.assertRaises(alerts.OpsError):
                alerts.read_unit(alerts.UNITS[0])

    def test_health_contract_not_just_http_200(self):
        for body in (b'{}', b'{"ok":false,"version":"0.4.2"}', b'[]', b'x' * 5000):
            with patch.object(alerts, "opener", return_value=SimpleNamespace(open=lambda *_args, **_kw: Response(body))):
                self.assertFalse(alerts.check_health(self.cfg["health_url"], 8))
        with patch.object(alerts, "opener", return_value=SimpleNamespace(open=lambda *_a, **_k: Response(b'{"ok":true,"version":"0.4.2"}'))):
            self.assertTrue(alerts.check_health(self.cfg["health_url"], 8))

    def telegram_ack(self, body):
        with patch.object(alerts, "credential", side_effect=lambda name: "123456:ABCDEF_12345678901234567890" if name == "telegram_token" else "1234567"), \
                patch.object(alerts, "opener", return_value=SimpleNamespace(open=lambda *_a, **_k: Response(json.dumps(body).encode()))):
            return alerts.send_telegram("test", 8)

    def test_telegram_ack_requires_private_exact_chat_and_message_id(self):
        good = {"ok": True, "result": {"message_id": 8, "chat": {"id": 1234567, "type": "private"}}}
        self.assertEqual(self.telegram_ack(good), 8)
        for value in ({"ok": False}, [], {"ok": True, "result": {"message_id": True, "chat": {"id": 1234567, "type": "private"}}},
                      {"ok": True, "result": {"message_id": 8, "chat": {"id": 999, "type": "private"}}},
                      {"ok": True, "result": {"message_id": 8, "chat": {"id": 1234567, "type": "group"}}}):
            with self.assertRaises(alerts.OpsError):
                self.telegram_ack(value)

    def test_telegram_error_never_contains_token_url(self):
        with patch.object(alerts, "credential", side_effect=lambda name: "123456:SECRET_12345678901234567890" if name == "telegram_token" else "1234567"), \
                patch.object(alerts, "opener", return_value=SimpleNamespace(open=lambda *_a, **_k: (_ for _ in ()).throw(
                    urllib.error.URLError("https://api.telegram.org/botSECRET/sendMessage")))):
            with self.assertRaises(alerts.OpsError) as error:
                alerts.send_telegram("test", 8)
            self.assertNotIn("SECRET", str(error.exception))

    def test_redirects_and_proxy_environment_disabled(self):
        with patch.object(alerts.urllib.request, "build_opener") as build:
            alerts.opener()
            self.assertEqual(build.call_args.args[0].proxies, {})
            self.assertIsNone(build.call_args.args[1].redirect_request(None, None, 302, None, None, "https://evil.test"))

    def test_config_rejects_unapproved_url_and_secrets_fields(self):
        path = self.root / "config.json"
        path.write_text(json.dumps(self.cfg))
        self.assertEqual(alerts.load_config(path), self.cfg)
        for change in ({"health_url": "https://evil.test/health"}, {"health_url": "http://user:password@100.95.237.109:8765/health"},
                       {"health_url": "http://100.95.237.109:8765/health?token=bad"}, {"openai_key": "bad"},
                       {"network_timeout_seconds": 90}, {"host_label": "unsafe\nlabel"}):
            path.write_text(json.dumps({**self.cfg, **change}))
            with self.assertRaises(alerts.OpsError):
                alerts.load_config(path)

    def test_corrupt_or_symlinked_state_rejected_without_overwrite(self):
        self.tick()
        path = Path(self.cfg["state_directory"]) / "state.json"
        state = self.state()
        state["components"]["control"]["pending"] = ["invented_status"]
        path.write_text(json.dumps(state))
        with self.assertRaises(alerts.OpsError):
            self.tick()
        path.unlink()
        path.symlink_to(self.root / "other")
        with self.assertRaises(OSError):
            self.tick()

    def test_only_systemd_declared_private_state_symlink_is_allowed(self):
        path = Path("/var/lib/pi-production-ops-alerts")
        link = SimpleNamespace(st_mode=0o120777, st_uid=0)
        parent = SimpleNamespace(st_mode=0o40755, st_uid=0)
        target = SimpleNamespace(st_mode=0o40700, st_uid=997)
        with patch.object(Path, "mkdir"), \
                patch.object(Path, "lstat", autospec=True, side_effect=lambda value: link if value == path else parent), \
                patch.object(Path, "stat", return_value=target), patch.object(alerts.os, "geteuid", return_value=997), \
                patch.object(alerts.os, "readlink", return_value="private/pi-production-ops-alerts"), \
                patch.dict(os.environ, {"STATE_DIRECTORY": str(path)}):
            self.assertEqual(alerts.private_directory(path), path)
            with patch.object(alerts.os, "readlink", return_value="/unrelated/target"):
                with self.assertRaises(alerts.OpsError):
                    alerts.private_directory(path)
            with patch.dict(os.environ, {"STATE_DIRECTORY": "/unrelated/path"}):
                with self.assertRaises(alerts.OpsError):
                    alerts.private_directory(path)

    def test_transport_smoke_separate_state_labeled_and_deduped(self):
        self.tick()
        main_state = self.state()
        self.cfg = {**self.cfg, "state_directory": str(self.root / "smoke"), "host_label": "mubtal-smoke"}
        self.assertEqual(self.tick(smoke="incident")["sent"], 1)
        self.assertEqual(self.tick(smoke="incident")["sent"], 0)
        self.assertEqual(self.tick(smoke="recovery")["sent"], 1)
        self.assertTrue(all(text.startswith("ТЕСТ") for text in self.messages))
        self.assertEqual(json.loads((self.root / "state/state.json").read_text()), main_state)

    def test_cli_smoke_cannot_use_live_state(self):
        config = self.root / "config.json"
        config.write_text(json.dumps(self.cfg))
        with patch.object(alerts.sys, "argv", ["ops-alerts.py", "--config", str(config), "--transport-smoke", "incident",
                                               "--smoke-state-directory", self.cfg["state_directory"]]), \
                patch.object(alerts, "run_once") as run, contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(alerts.main(), 1)
            run.assert_not_called()
            self.assertEqual(stderr.getvalue().strip(), '{"status":"monitor_failed"}')

    def test_unit_has_independent_identity_only_telegram_credentials_and_fixed_timeout(self):
        root = Path(__file__).resolve().parents[1]
        service = (root / "deploy/production/ops-alerts.service").read_text()
        self.assertIn("User=pi-ops-alerts", service)
        self.assertIn("Group=pi-ops-alerts", service)
        self.assertNotIn("DynamicUser=", service)
        self.assertIn("/usr/local/lib/pi-production/ops-alerts-20261018.2.py", service)
        self.assertIn("TimeoutStartSec=90", service)
        self.assertIn("WorkingDirectory=/", service)
        self.assertNotIn("Requires=pi-production", service)
        self.assertNotIn("/opt/pi-production/current", service)
        self.assertEqual([line.split(":")[0] for line in service.splitlines() if line.startswith("LoadCredential=")],
                         ["LoadCredential=telegram_token", "LoadCredential=telegram_chat"])


if __name__ == "__main__":
    unittest.main()
