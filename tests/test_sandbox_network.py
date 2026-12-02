"""Local network and resource boundaries; no provider or user credentials."""
import json
import os
from pathlib import Path
import platform
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

from piengine import sandbox


class NetworkProfileTests(unittest.TestCase):
    def test_limited_named_executable_resolves_before_execv(self):
        with tempfile.TemporaryDirectory() as root:
            probe = Path(root) / 'limit-probe'
            probe.write_text('#!' + sys.executable + '\nprint("LIMIT_WRAPPER_OK")\n')
            probe.chmod(0o700)
            workspace = Path(root) / 'work'
            workspace.mkdir()
            with patch.object(sandbox, 'SAFE_PATH', root):
                command = sandbox._limited_command(['limit-probe'], sandbox.ResourceLimits())
            result = sandbox.run_process(command, cwd=workspace, env=sandbox.clean_env(workspace), timeout=5)
            self.assertIsNone(result.error, result.stderr)
            self.assertEqual(result.stdout.strip(), 'LIMIT_WRAPPER_OK')
            self.assertEqual(command[5], str(probe.resolve()))

    def test_io_setup_failure_still_kills_and_reaps_child(self):
        real_popen = sandbox.subprocess.Popen
        real_selector = sandbox.selectors.DefaultSelector
        for fail_at in ('constructor', 'register'):
            children = []
            def spawn(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                children.append(child)
                return child
            with self.subTest(fail_at=fail_at), tempfile.TemporaryDirectory() as root:
                selector = real_selector()
                try:
                    if fail_at == 'constructor':
                        failure = patch.object(sandbox.selectors, 'DefaultSelector',
                                               side_effect=OSError(24, 'synthetic setup failure'))
                    else:
                        failure = patch.object(selector, 'register',
                                               side_effect=OSError(24, 'synthetic setup failure'))
                    with patch.object(sandbox.subprocess, 'Popen', side_effect=spawn), \
                         patch.object(sandbox.selectors, 'DefaultSelector', return_value=selector), \
                         failure, self.assertRaises(OSError):
                        sandbox.run_process([sys.executable, '-I', '-c',
                                             'import time; time.sleep(30)'],
                                            cwd=root, env={}, timeout=1)
                    self.assertEqual(len(children), 1)
                    self.assertIsNotNone(children[0].poll())
                    self.assertTrue(children[0].stdout.closed)
                    self.assertTrue(children[0].stderr.closed)
                finally:
                    selector.close()
                    for child in children:
                        if child.poll() is None:
                            os.killpg(child.pid, signal.SIGKILL)
                            child.wait(timeout=2)
                        child.stdout.close()
                        child.stderr.close()

    def test_default_profile_stays_network_denied(self):
        with tempfile.TemporaryDirectory() as root:
            profile = sandbox.seatbelt_profile(root, sys.executable)
        self.assertNotIn("network-outbound", profile)
        self.assertNotIn("SYS_setsid", profile)

    def test_only_selected_tcp_ports_and_descendant_cleanup_granted(self):
        with tempfile.TemporaryDirectory() as root:
            profile = sandbox.seatbelt_profile(root, sys.executable, network_ports=(1234, 5678))
        self.assertIn('(allow network-outbound (remote tcp "localhost:1234" "localhost:5678"))', profile)
        self.assertIn('(deny syscall-unix (syscall-number SYS_setsid SYS_setpgid SYS_posix_spawn))', profile)
        self.assertNotIn('(allow network-inbound', profile)
        self.assertNotIn('(remote udp', profile)

    def test_invalid_or_duplicate_ports_cannot_alter_profile(self):
        with tempfile.TemporaryDirectory() as root:
            for ports in ((0,), (65536,), (-1,), (True,), (1.0,), ('443',), (1234, 1234),
                          ('443") (allow network*)',)):
                with self.subTest(ports=ports), self.assertRaises(ValueError):
                    sandbox.seatbelt_profile(root, sys.executable, network_ports=ports)

    def test_resource_limits_reject_invalid_values(self):
        for field in ('cpu_seconds', 'file_bytes', 'open_files'):
            for value in (True, 0, -1, 1.5, '100'):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    sandbox.ResourceLimits(**{field: value})

    def test_limits_use_fresh_interpreter_not_preexec_or_workspace_script(self):
        wrapped = sandbox._limited_command(['/usr/bin/sandbox-exec', '-p', 'profile', '/bin/echo', 'ok'],
                                           sandbox.ResourceLimits())
        self.assertEqual(wrapped[:3], [str(Path(sys.executable).resolve()), '-I', '-c'])
        self.assertIn('resource.setrlimit', wrapped[3])
        self.assertEqual(json.loads(wrapped[4])['RLIMIT_CORE'], 0)
        self.assertEqual(wrapped[5], '/usr/bin/sandbox-exec')


@unittest.skipUnless(platform.system() == 'Darwin' and Path('/usr/bin/sandbox-exec').is_file(),
                     'macOS Seatbelt required')
class LocalBoundaryTests(unittest.TestCase):
    def run_isolated(self, code, *, limits, timeout=5, network_ports=()):
        with tempfile.TemporaryDirectory(prefix='pi-resource-test-') as root:
            command = [str(Path(sys.executable).resolve()), '-I', '-c', code]
            return sandbox.run_process(sandbox.isolated_command(command, root,
                                        network_ports=network_ports, limits=limits),
                                       cwd=root, env=sandbox.clean_env(root), timeout=timeout)

    def test_local_two_port_probe_verifies_network_and_files(self):
        result = sandbox.probe_network_isolation()
        self.assertTrue(result['available'], result)
        self.assertFalse(result['live_model_ready'])
        self.assertTrue(result['checks']['relay_tcp_allowed'])
        self.assertTrue(result['checks']['observer_tcp_allowed'])
        self.assertTrue(result['checks']['other_tcp_denied'])
        self.assertTrue(result['checks']['unix_socket_denied'])
        self.assertTrue(result['checks']['setsid_denied'])
        self.assertTrue(result['checks']['setpgid_denied'])
        self.assertTrue(result['checks']['spawn_session_denied'])
        self.assertTrue(result['checks']['spawn_group_denied'])

    def test_hard_resource_limits_survive_exec_and_fork(self):
        code = r'''
import json,resource,subprocess,sys
names=['RLIMIT_CPU','RLIMIT_FSIZE','RLIMIT_NOFILE','RLIMIT_CORE']
out={name:resource.getrlimit(getattr(resource,name)) for name in names}
child="import resource;print(resource.getrlimit(resource.RLIMIT_NOFILE)[1])"
out['child_fds']=int(subprocess.check_output([sys.executable,'-I','-c',child]))
try:
    resource.setrlimit(resource.RLIMIT_NOFILE,(129,129))
    out['can_raise_limit']=True
except (OSError,ValueError):out['can_raise_limit']=False
print(json.dumps(out))
'''
        result = self.run_isolated(code, limits=sandbox.ResourceLimits(cpu_seconds=4,
                                                                       file_bytes=1024*1024,
                                                                       open_files=128))
        self.assertIsNone(result.error, result)
        observed = json.loads(result.stdout)
        self.assertEqual(observed['RLIMIT_CPU'], [4, 4])
        self.assertEqual(observed['RLIMIT_FSIZE'], [1024*1024, 1024*1024])
        self.assertEqual(observed['RLIMIT_NOFILE'], [128, 128])
        self.assertEqual(observed['RLIMIT_CORE'], [0, 0])
        self.assertEqual(observed['child_fds'], 128)
        self.assertFalse(observed['can_raise_limit'])

    def test_file_limit_bounds_individual_file_and_fd_limit_is_enforced(self):
        code = r'''
import errno,json,os,pathlib
out={};f=open('bounded.bin','wb',buffering=0)
try:
    f.write(b'x'*2048);f.write(b'y')
except OSError as exc:out['file_error']=exc.errno
f.close();out['file_size']=pathlib.Path('bounded.bin').stat().st_size
files=[]
try:
    for _ in range(100):files.append(open('/dev/null','rb'))
except OSError as exc:out['fd_error']=exc.errno
for f in files:f.close()
print(json.dumps(out))
'''
        result = self.run_isolated(code, limits=sandbox.ResourceLimits(file_bytes=1024,open_files=32))
        self.assertIsNone(result.error, result)
        observed = json.loads(result.stdout)
        self.assertEqual(observed['file_size'], 1024)
        self.assertEqual(observed['file_error'], 27)  # EFBIG
        self.assertEqual(observed['fd_error'], 24)  # EMFILE

    def test_cpu_limit_ends_busy_process_without_waiting_for_wall_timeout(self):
        result = self.run_isolated('while True: pass',
                                   limits=sandbox.ResourceLimits(cpu_seconds=1),timeout=5)
        self.assertNotEqual(result.error, 'timeout')
        self.assertIn(result.returncode, (-signal.SIGKILL, -signal.SIGXCPU))


if __name__ == '__main__':
    unittest.main()
