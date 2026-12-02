import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location('backup_provision', ROOT / 'deploy/production/provision-backup.py')
provisioner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provisioner)
EFFECTIVE_PRIVATE = (
    'port 49222\naddressfamily inet\nlistenaddress 100.118.133.30:49222\nallowusers pi-backup\n'
    'authenticationmethods publickey\npubkeyauthentication yes\npasswordauthentication no\n'
    'kbdinteractiveauthentication no\npermitrootlogin no\ndisableforwarding yes\npermittty no\n'
    'permituserrc no\nusepam yes\nforcecommand ' + provisioner.RECEIVER_COMMAND + '\n')


class ProvisionTest(unittest.TestCase):
    def exercise(self, *, prior=b'', lose_existing_user=False, private_effective=None,
                 readiness_fail=False, full=False, expect_error=False):
        deploy, events = Mock(), []
        main_reads = 0

        def capture(_, host, command):
            nonlocal main_reads
            events.append(('capture', host, command))
            if command.endswith('ssh_host_ed25519_key.pub'):
                return b'ssh-ed25519 PUBLIC_HOST_KEY\n'
            if 'getent passwd' in command or '.ssh/authorized_keys' in command:
                return b''
            if '80-pi-production-backup.conf' in command:
                return prior
            if command == 'sudo /usr/sbin/sshd -T':
                main_reads += 1
                return (b'allowusers ubuntu\nallowusers opc\nallowusers pi-backup\n' if main_reads == 1
                        else b'allowusers ubuntu\n' if lose_existing_user else b'allowusers ubuntu\nallowusers opc\n')
            if command in {'sudo /usr/sbin/sshd -t', 'sudo /usr/sbin/sshd -t -f /etc/pi-production/backup-sshd.conf',
                           'sudo systemctl is-active --quiet pi-production-backup-sshd.service'}:
                return b''
            if command == 'sudo /usr/sbin/sshd -T -f /etc/pi-production/backup-sshd.conf':
                return (private_effective if private_effective is not None else EFFECTIVE_PRIVATE).encode()
            if command == provisioner.private_readiness_command():
                if readiness_fail:
                    raise subprocess.CalledProcessError(1, 'private-listener-readiness')
                return b''
            self.fail('unexpected remote capture: ' + command)

        deploy.remote.side_effect = lambda host, command: events.append(('remote', host, command))
        deploy.put.side_effect = lambda host, path, data, **kwargs: events.append(('put', host, path))
        with patch.object(provisioner, 'capture', side_effect=capture), contextlib.redirect_stdout(io.StringIO()):
            if full:
                with tempfile.TemporaryDirectory() as root:
                    recovery = Path(root).resolve() / 'recovery'
                    recovery.mkdir(mode=0o700)
                    for name in ('recovery.key', 'recovery.pem', 'backup_transport', 'backup_transport.pub'):
                        (recovery / name).write_text('FAKE_PUBLIC_OR_PRIVATE_TEST_DATA')
                    with patch.object(provisioner, 'deploy_module', return_value=deploy):
                        provisioner.provision(recovery, '/unused/openssl')
            elif expect_error:
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    provisioner.provision_private_listener(deploy)
            else:
                provisioner.provision_private_listener(deploy)
        return deploy, events

    def test_private_listener_validates_then_starts_without_main_ssh_changes(self):
        deploy, events = self.exercise()
        check = ('capture', 'aish', 'sudo /usr/sbin/sshd -t -f /etc/pi-production/backup-sshd.conf')
        start = ('remote', 'aish', 'sudo systemctl restart pi-production-backup-sshd.service')
        probe = ('capture', 'aish', provisioner.private_readiness_command())
        self.assertLess(events.index(check), events.index(start))
        self.assertLess(events.index(start), events.index(probe))
        commands = [call.args[1] for call in deploy.remote.call_args_list]
        self.assertFalse(any('reload ssh.service' in command or 'restart ssh' in command
                             or 'tailscale' in command for command in commands))
        self.assertFalse(any('sshd_config.d' in call.args[1] for call in deploy.put.call_args_list))

    def test_only_exact_old_managed_policy_removed_after_new_listener_ready(self):
        deploy, events = self.exercise(prior=provisioner.legacy_policy())
        probe = ('capture', 'aish', provisioner.private_readiness_command())
        removal = ('remote', 'aish', 'sudo rm -- ' + provisioner.OLD_POLICY_PATH)
        reload = ('remote', 'aish', 'sudo systemctl reload ssh.service')
        self.assertLess(events.index(probe), events.index(removal))
        self.assertLess(events.index(removal), events.index(reload))
        self.assertFalse(any('sshd_config.d' in call.args[1] for call in deploy.put.call_args_list))

    def test_unrelated_policy_is_never_removed_or_replaced(self):
        deploy, _ = self.exercise(prior=b"# someone else's SSH configuration\n", expect_error=True)
        deploy.remote.assert_not_called()
        deploy.put.assert_not_called()

    def test_main_user_loss_restores_old_policy_without_reload(self):
        deploy, _ = self.exercise(prior=provisioner.legacy_policy(), lose_existing_user=True, expect_error=True)
        commands = [call.args[1] for call in deploy.remote.call_args_list]
        self.assertNotIn('sudo systemctl reload ssh.service', commands)
        restored = [call.args[2] for call in deploy.put.call_args_list if call.args[1] == provisioner.OLD_POLICY_PATH]
        self.assertEqual(restored, [provisioner.legacy_policy()])

    def test_failed_private_probe_never_removes_dropin_or_reloads_main_ssh(self):
        deploy, _ = self.exercise(prior=provisioner.legacy_policy(), readiness_fail=True, expect_error=True)
        commands = [call.args[1] for call in deploy.remote.call_args_list]
        self.assertFalse(any('sudo rm' in command or 'reload ssh.service' in command for command in commands))

    def test_public_or_extra_listener_and_unexpected_user_rejected_before_start(self):
        for effective in (EFFECTIVE_PRIVATE.replace('100.118.133.30:49222', '0.0.0.0:49222'),
                          EFFECTIVE_PRIVATE + 'listenaddress 127.0.0.1:49222\n',
                          EFFECTIVE_PRIVATE + 'allowusers ubuntu\n'):
            with self.subTest(effective=effective):
                deploy, _ = self.exercise(private_effective=effective, expect_error=True)
                self.assertFalse(any('systemctl enable ' in call.args[1] or 'systemctl restart ' in call.args[1]
                                     for call in deploy.remote.call_args_list))

    def test_actual_unit_and_config_are_private_and_independent(self):
        config = (ROOT / 'deploy/production/backup-sshd.conf').read_text()
        unit = (ROOT / 'deploy/production/backup-sshd.service').read_text()
        self.assertIn('ListenAddress 100.118.133.30\n', config)
        self.assertIn('Port 49222\n', config)
        self.assertNotIn('0.0.0.0', config)
        self.assertIn('ForceCommand ' + provisioner.RECEIVER_COMMAND + '\n', config)
        self.assertIn('PidFile /run/pi-production-backup-sshd/sshd.pid\n', config)
        self.assertIn('HostKey /etc/ssh/ssh_host_ed25519_key\n', config)
        self.assertIn('RuntimeDirectory=pi-production-backup-sshd\n', unit)
        self.assertIn('ReadWritePaths=/var/lib/pi-production-offsite\n', unit)
        self.assertIn('ProtectSystem=strict\n', unit)
        self.assertIn('ExecStartPre=/usr/sbin/sshd -t -f /etc/pi-production/backup-sshd.conf\n', unit)
        self.assertNotIn('ssh.service', unit.split('[Unit]', 1)[1])
        self.assertNotIn('RestrictSUIDSGID=true', unit)
        self.assertNotIn('NoNewPrivileges=true', unit)

    def test_probe_is_bounded_and_uses_private_port_only(self):
        probe = provisioner.private_readiness_command()
        self.assertIn('range(20)', probe)
        self.assertIn("('100.118.133.30', 49222)", probe)
        self.assertIn('timeout=1', probe)
        self.assertIn("b'SSH-2.0-'", probe)

    def test_full_provision_pins_existing_host_key_and_does_not_enable_backup_timer(self):
        deploy, _ = self.exercise(full=True)
        commands = [call.args[1] for call in deploy.remote.call_args_list]
        self.assertFalse(any('enable' in command and 'backup.timer' in command for command in commands))
        config = next(call.args[2] for call in deploy.put.call_args_list if call.args[1].endswith('/backup.json'))
        self.assertEqual(json.loads(config)['ssh_port'], 49222)
        known_hosts = next(call.args[2] for call in deploy.put.call_args_list if call.args[1].endswith('/backup_known_hosts'))
        self.assertTrue(known_hosts.startswith(b'[100.118.133.30]:49222 ssh-ed25519 '))


if __name__ == '__main__':
    unittest.main()
