import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "deploy/production" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


backup = load("pi_backup_test", "backup.py")
receiver = load("pi_backup_receiver_test", "backup-receiver.py")


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)

    def tearDown(self):
        self.temporary.cleanup()

    def put(self, name, data, mode=0o600):
        path = self.root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def protocol(self, body=None, name="pi-production-20261018T123456Z-0123456789abcdef.cms", **changes):
        body = body if body is not None else b"\x30\x82" + b"encrypted opaque bytes" * 8
        header = {"version": 1, "name": name, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        header.update(changes)
        return io.BytesIO(json.dumps(header).encode() + b"\n" + body)

    def public_files(self):
        config = self.root / "config"
        config.mkdir(mode=0o700)
        control = {"bind": "100.95.237.109", "port": 8765,
                   "database": "dbname=pi_production user=pi-prod host=/var/run/postgresql",
                   "openai_key": "do-not-copy"}
        generator = {"control_url": "http://100.95.237.109:8765", "spool": "/var/lib/pi-production-generator",
                     "codex_runner_socket": "/run/pi-production-codex/runner.sock",
                     "codex_gateway_dir": "/run/pi-production-gateway", "token": "do-not-copy"}
        self.put("config/control.json", json.dumps(control).encode())
        self.put("config/generator.json", json.dumps(generator).encode())
        release = self.root / "20261018.8"
        release.mkdir()
        self.put("20261018.8/release-manifest.json", json.dumps({"format": 1, "files": {
            "piengine/production/cli.py": {"bytes": 10, "sha256": "a" * 64}}}).encode())
        return {**backup.public_config(config), **backup.release_metadata(release)}

    def archive(self):
        output = io.BytesIO()
        manifest = backup.build_archive(io.BytesIO(b"PGDMPsynthetic-test-dump"), output,
                                        self.public_files(), "2026-10-18T12:34:56+00:00")
        output.seek(0)
        return output, manifest

    def test_receiver_atomic_upload_idempotence_and_modes(self):
        result = receiver.receive(self.protocol(), self.root)
        path = self.root / result["name"]
        self.assertEqual(result["status"], "stored")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(receiver.receive(self.protocol(), self.root)["status"], "exists")
        self.assertFalse(list(self.root.glob("*.next")))
        self.assertEqual(path.stat().st_nlink, 1)

    def test_receiver_rejects_truncated_corrupted_and_trailing_input(self):
        for mutate in (lambda data: data[:-1], lambda data: data + b"x",
                       lambda data: data[:-1] + b"X"):
            with self.subTest(mutate=mutate):
                with self.assertRaises(receiver.ReceiveError):
                    receiver.receive(io.BytesIO(mutate(self.protocol().getvalue())), self.root)
                self.assertEqual(list(self.root.glob("*.cms")), [])
                self.assertEqual(list(self.root.glob(".*.next")), [])

    def test_receiver_rejects_unbounded_and_unsafe_headers(self):
        for changes in ({"name": "../../escape.cms"}, {"name": "/tmp/escape.cms"}, {"bytes": True},
                        {"bytes": receiver.MAX_BYTES + 1}, {"bytes": 0}, {"version": True},
                        {"sha256": "a" * 63}, {"extra": "x"}):
            with self.subTest(changes=changes), self.assertRaises(receiver.ReceiveError):
                receiver.receive(self.protocol(**changes), self.root)
        with self.assertRaises(receiver.ReceiveError):
            receiver.receive(io.BytesIO(b"x" * 1025 + b"\n"), self.root)

    def test_receiver_rejects_non_der_plaintext(self):
        with self.assertRaises(receiver.ReceiveError):
            receiver.receive(self.protocol(b"PGDMP" + b"not encrypted" * 10), self.root)

    def test_receiver_refuses_overwrite_and_symlink(self):
        name = "pi-production-20261018T123456Z-0123456789abcdef.cms"
        target = self.put(name, b"unrelated original data")
        with self.assertRaises(receiver.ReceiveError):
            receiver.receive(self.protocol(name=name), self.root)
        self.assertEqual(target.read_bytes(), b"unrelated original data")
        target.unlink()
        target.symlink_to(self.put("untouched", b"important"))
        with self.assertRaises(receiver.ReceiveError):
            receiver.receive(self.protocol(name=name), self.root)
        self.assertEqual((self.root / "untouched").read_bytes(), b"important")

    def test_receiver_retention_preserves_acknowledged_older_retry(self):
        for number in range(4):
            name = f"pi-production-20261018T12345{number}Z-0123456789abcdef.cms"
            receiver.receive(self.protocol(name=name), self.root, keep=2)
        self.assertEqual(len(list(self.root.glob("*.cms"))), 2)
        old = "pi-production-20200101T000000Z-0123456789abcdef.cms"
        result = receiver.receive(self.protocol(name=old), self.root, keep=2)
        self.assertTrue((self.root / result["name"]).is_file())
        self.assertEqual(len(list(self.root.glob("*.cms"))), 2)

    def test_receiver_requires_private_owned_storage(self):
        os.chmod(self.root, 0o755)
        with self.assertRaises(receiver.ReceiveError):
            receiver.receive(self.protocol(), self.root)

    def test_abandoned_ciphertext_fragments_cleaned_and_outage_quota_bounded(self):
        partial = self.put(".pi-production-20261018T000000Z-0123456789abcdef.cms.next", b"old ciphertext fragment")
        receiver.receive(self.protocol(), self.root)
        self.assertFalse(partial.exists())
        partial = self.put(".pi-production-20261018T000001Z-0123456789abcdef.cms.next", b"old ciphertext fragment")
        for number in range(3):
            self.put(f"pi-production-20261018T00000{number}Z-0123456789abcdef.cms", b"encrypted")
        cfg = {"retain_local": 2}
        with patch.object(backup, "send_snapshot", side_effect=backup.BackupError("offline")) as send, \
             self.assertRaises(backup.BackupError):
            backup.ensure_capacity(self.root, cfg, "key")
        send.assert_called_once()
        self.assertFalse(partial.exists())
        self.assertEqual(len(list(self.root.glob("*.cms"))), 4)

    def test_outage_quota_autoheals_only_after_exact_existing_ciphertext_receipt(self):
        cfg = {"retain_local": 2}
        for number in range(4):
            self.put(f"pi-production-20261018T00000{number}Z-0123456789abcdef.cms", b"encrypted")
        with patch.object(backup, "send_snapshot", return_value={"status": "exists"}) as send:
            backup.ensure_capacity(self.root, cfg, "key")
        self.assertTrue(str(send.call_args.args[0]).endswith("000003Z-0123456789abcdef.cms"))
        self.assertEqual(len(list(self.root.glob("*.cms"))), 2)
        with patch.object(backup, "send_snapshot") as send:
            backup.ensure_capacity(self.root, cfg, "key")
            send.assert_not_called()

    def test_wrong_existing_ciphertext_ack_preserves_quota_files(self):
        cfg = {"retain_local": 2, "max_snapshot_bytes": backup.MAX_BYTES,
               "ssh_known_hosts": str(self.put("known_hosts", b"pinned host key")),
               "ssh_port": 49222, "ssh_host": "100.118.133.30", "ssh_user": "pi-backup"}
        key = self.put("transport_key", b"private key")
        for number in range(4):
            self.put(f"pi-production-20261018T00000{number}Z-0123456789abcdef.cms", b"encrypted")

        def wrong_receipt(command, *, stdin, stdout, maximum, timeout):
            header = json.loads(stdin.readline())
            header.pop("version")
            header.update(status="stored", sha256="0" * 64)
            stdout.write(json.dumps(header).encode())
            stdout.flush()

        with patch.object(backup, "run", side_effect=wrong_receipt), self.assertRaises(backup.BackupError):
            backup.ensure_capacity(self.root, cfg, key)
        self.assertEqual(len(list(self.root.glob("*.cms"))), 4)

    def test_receiver_cli_rejects_arbitrary_ssh_command(self):
        env = dict(os.environ, SSH_ORIGINAL_COMMAND="rm -rf forbidden")
        result = subprocess.run([shutil.which("python3"), str(ROOT / "deploy/production/backup-receiver.py"),
                                 "--directory", str(self.root)], input=self.protocol().getvalue(),
                                capture_output=True, env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(self.root.glob("*.cms")))

    def test_public_config_drops_unknown_secret_keys_and_rejects_secret_dsn(self):
        files = self.public_files()
        self.assertFalse(any(b"do-not-copy" in value for value in files.values()))
        path = self.root / "config/control.json"
        cfg = json.loads(path.read_text())
        cfg["database"] += " password=do-not-copy"
        path.write_text(json.dumps(cfg))
        with self.assertRaises(backup.BackupError):
            backup.public_config(path.parent)

    def test_public_config_rejects_credentials_in_url(self):
        self.public_files()
        path = self.root / "config/generator.json"
        cfg = json.loads(path.read_text())
        cfg["control_url"] = "http://secret:password@100.95.237.109:8765"
        path.write_text(json.dumps(cfg))
        with self.assertRaises(backup.BackupError):
            backup.public_config(path.parent)

    def test_archive_has_only_allowlisted_files_and_hashes(self):
        archive, manifest = self.archive()
        with tarfile.open(fileobj=archive, mode="r:") as tar:
            self.assertEqual(set(tar.getnames()), backup.MEMBERS | {"manifest.json"})
            for name, record in manifest["files"].items():
                content = tar.extractfile(name).read()
                self.assertEqual(hashlib.sha256(content).hexdigest(), record["sha256"])
                self.assertEqual(len(content), record["bytes"])

    def test_backup_configuration_forbids_other_hosts_and_transport_users(self):
        cfg = json.loads((ROOT / "deploy/production/backup-config.example.json").read_text())
        path = self.put("backup.json", json.dumps(cfg).encode())
        self.assertEqual(backup.load_config(path)["ssh_host"], "100.118.133.30")
        for field, value in (("ssh_host", "example.org"), ("ssh_host", "8.8.8.8"),
                             ("ssh_user", "root"), ("retain_local", 1), ("format", True)):
            bad = dict(cfg, **{field: value})
            path.write_text(json.dumps(bad))
            with self.subTest(field=field), self.assertRaises((backup.BackupError, ValueError)):
                backup.load_config(path)

    def test_sender_requires_exact_receipt_and_pinned_ssh(self):
        path = self.put("pi-production-20261018T123456Z-0123456789abcdef.cms", b"\x30\x82" + b"x" * 64)
        key = self.put("key", b"dummy private transport key")
        known = self.put("known_hosts", b"pinned host key")
        cfg = {"max_snapshot_bytes": backup.MAX_BYTES, "ssh_known_hosts": str(known),
               "ssh_port": 49222, "ssh_host": "100.118.133.30", "ssh_user": "pi-backup"}

        def fake_run(command, *, stdin, stdout, maximum, timeout):
            self.assertIn("StrictHostKeyChecking=yes", command)
            self.assertIn("IdentityAgent=none", command)
            self.assertEqual(command[-1], "pi-backup-receive-v1")
            header = json.loads(stdin.readline())
            self.assertEqual(hashlib.sha256(stdin.read()).hexdigest(), header["sha256"])
            stdout.write(json.dumps({"status": "stored", **{k: header[k] for k in ("name", "bytes", "sha256")}}).encode())
            stdout.flush()

        with patch.object(backup, "run", side_effect=fake_run):
            self.assertEqual(backup.send_snapshot(path, cfg, key)["status"], "stored")

        def wrong_receipt(command, *, stdin, stdout, maximum, timeout):
            stdout.write(b'{"status":"stored","name":"wrong","bytes":1,"sha256":"wrong"}')
            stdout.flush()

        with patch.object(backup, "run", side_effect=wrong_receipt), self.assertRaises(backup.BackupError):
            backup.send_snapshot(path, cfg, key)

    def systemd_key_metadata(self, *, mode=0o440, uid=0, gid=0, directory_mode=0o550,
                             directory_uid=0, directory_gid=0, base_mode=0o755):
        directory = Path("/run/credentials/pi-production-backup.service")
        key = directory / "backup_transport"
        metadata = {
            key: SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid, st_gid=gid,
                                 st_nlink=1, st_size=411),
            directory: SimpleNamespace(st_mode=stat.S_IFDIR | directory_mode,
                                       st_uid=directory_uid, st_gid=directory_gid),
            directory.parent: SimpleNamespace(st_mode=stat.S_IFDIR | base_mode, st_uid=0, st_gid=0),
        }
        original = Path.lstat

        def fake_lstat(path, *args, **kwargs):
            return metadata[path] if path in metadata else original(path, *args, **kwargs)

        return directory, key, fake_lstat

    def test_systemd_root_owned_0440_transport_credential_accepted_only_for_transport(self):
        directory, key, metadata = self.systemd_key_metadata()
        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(directory)}), \
             patch.object(Path, "lstat", metadata):
            self.assertEqual(backup.transport_key_file(key), key)
            with self.assertRaises(backup.BackupError):
                backup.regular_file(key, 65536, private=True)

    def test_systemd_transport_credential_rejects_world_group_write_and_unsafe_owner(self):
        for changes in ({"mode": 0o444}, {"mode": 0o460}, {"mode": 0o660}, {"mode": 0o450},
                        {"uid": os.geteuid() or 997}, {"gid": 987}, {"directory_mode": 0o570},
                        {"directory_mode": 0o555}, {"directory_uid": 997}, {"directory_gid": 987},
                        {"base_mode": 0o775}):
            directory, key, metadata = self.systemd_key_metadata(**changes)
            with self.subTest(changes=changes), patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(directory)}), \
                 patch.object(Path, "lstat", metadata), self.assertRaises(backup.BackupError):
                backup.transport_key_file(key)

    def test_group_readable_transport_key_outside_exact_systemd_directory_rejected(self):
        ordinary = self.put("group-readable-key", b"secret", mode=0o440)
        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(self.root)}), self.assertRaises(backup.BackupError):
            backup.transport_key_file(ordinary)
        directory, key, metadata = self.systemd_key_metadata()
        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": "/run/credentials/another.service"}), \
             patch.object(Path, "lstat", metadata), self.assertRaises(backup.BackupError):
            backup.transport_key_file(key)

    def test_existing_private_transport_key_stays_supported(self):
        for mode in (0o400, 0o600):
            key = self.put("private-transport-" + oct(mode), b"secret", mode=mode)
            self.assertEqual(backup.transport_key_file(key), key)

    def test_failure_does_not_prune_or_mark_success_and_plaintext_is_unlinked(self):
        self.public_files()
        state = self.root / "state"
        state.mkdir(mode=0o700)
        keyroot = self.root / "credentials"
        keyroot.mkdir(mode=0o700)
        self.put("credentials/backup_transport", b"fake-key")
        cert = self.put("certificate", b"fake-cert")
        known = self.put("hosts", b"fake-hosts")
        cfg = {"state_directory": str(state), "recipient_certificate": str(cert),
               "ssh_known_hosts": str(known), "max_snapshot_bytes": backup.MAX_BYTES, "retain_local": 2}
        existing = []
        for number in range(3):
            existing.append(self.put(f"state/pi-production-20261018T00000{number}Z-0123456789abcdef.cms", b"ciphertext"))

        def fake_run(command, **kwargs):
            if command[0].endswith("pg_dump"):
                # There must be no named plaintext file, even while pg_dump runs.
                self.assertEqual({p.name for p in state.iterdir()}, {p.name for p in existing} | {".lock"})
                kwargs["stdout"].write(b"PGDMPsynthetic dump")
                kwargs["stdout"].flush()

        def fake_encrypt(archive, destination, certificate, **kwargs):
            destination.write_bytes(b"\x30\x82" + b"encrypted" * 20)
            os.chmod(destination, 0o600)

        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(keyroot)}), \
             patch.object(backup, "tool", side_effect=lambda name: "/usr/bin/" + name), \
             patch.object(backup, "run", side_effect=fake_run), \
             patch.object(backup, "encrypt_archive", side_effect=fake_encrypt), \
             patch.object(backup, "send_snapshot", side_effect=backup.BackupError("offline")):
            with self.assertRaises(backup.BackupError):
                backup.snapshot(cfg, config_root=self.root / "config", release=self.root / "20261018.8")
        self.assertTrue(all(path.exists() for path in existing))
        self.assertFalse((state / "last-success.json").exists())
        self.assertEqual(len(list(state.glob("*.cms"))), 4)
        self.assertFalse(list(state.glob(".*.next")))

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for real CMS roundtrip")
    def test_actual_cms_roundtrip_and_tamper_rejection(self):
        openssl = shutil.which("openssl")
        version = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=10).stdout
        if not version.startswith("OpenSSL 3."):
            self.skipTest("OpenSSL 3 with CMS AES-GCM is required")
        key, cert = self.root / "recovery.key", self.root / "recovery.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-out", str(cert), "-subj", "/CN=PI backup temporary test/", "-days", "1"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=30)
        os.chmod(key, 0o600)
        archive, manifest = self.archive()
        encrypted = self.root / "snapshot.cms"
        with tempfile.TemporaryFile(dir=self.root) as actual:
            actual.write(archive.getvalue())
            actual.seek(0)
            backup.encrypt_archive(actual, encrypted, cert, openssl=openssl)
        result = backup.recover(encrypted, key, cert, self.root / "recovered", openssl=openssl)
        self.assertEqual(result["status"], "verified")
        self.assertEqual((self.root / "recovered/database.dump").read_bytes(), b"PGDMPsynthetic-test-dump")
        data = bytearray(encrypted.read_bytes())
        data[-1] ^= 1
        encrypted.write_bytes(data)
        with self.assertRaises(backup.BackupError):
            backup.recover(encrypted, key, cert, self.root / "tampered-output", openssl=openssl)
        self.assertFalse((self.root / "tampered-output").exists())

    def test_recovery_rejects_unsafe_archive_before_plaintext_output(self):
        malicious = io.BytesIO()
        with tarfile.open(fileobj=malicious, mode="w") as tar:
            content = b"evil"
            info = tarfile.TarInfo("../../escape")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        key = self.put("recovery.key", b"fake-private-key")
        cert = self.put("recovery.pem", b"fake-cert")
        snapshot = self.put("snapshot.cms", b"opaque encrypted bytes")

        def fake_decrypt(command, *, stdout, maximum):
            stdout.write(malicious.getvalue())
            stdout.flush()

        with patch.object(backup, "run", side_effect=fake_decrypt), self.assertRaises(backup.BackupError):
            backup.recover(snapshot, key, cert, self.root / "unsafe-recovery", openssl="/fake/openssl")
        self.assertFalse((self.root / "unsafe-recovery").exists())

    def test_recovery_cli_routes_explicit_openssl_executable(self):
        executable = self.put("openssl3", b"#!/bin/sh\nexit 0\n", mode=0o700)
        argv = ["backup.py", "recover", "--snapshot", "snapshot.cms", "--key", "key",
                "--certificate", "certificate", "--output", "new-output", "--openssl", str(executable)]
        with patch("sys.argv", argv), patch.object(backup, "recover", return_value={"status": "verified"}) as recover, \
             patch("sys.stdout", io.StringIO()):
            self.assertEqual(backup.main(), 0)
        recover.assert_called_once_with("snapshot.cms", "key", "certificate", "new-output", openssl=str(executable.resolve()))

    def test_recovery_cli_rejects_relative_nonexecutable_or_nonfile_openssl(self):
        no_execute = self.put("no-execute", b"not executable", mode=0o600)
        for path in ("relative/openssl", str(no_execute), str(self.root), str(self.root / "missing")):
            argv = ["backup.py", "recover", "--snapshot", "snapshot.cms", "--key", "key",
                    "--certificate", "certificate", "--output", "new-output", "--openssl", path]
            with self.subTest(path=path), patch("sys.argv", argv), \
                 patch.object(backup, "recover") as recover, patch("sys.stderr", io.StringIO()):
                self.assertEqual(backup.main(), 1)
                recover.assert_not_called()


if __name__ == "__main__":
    unittest.main()
