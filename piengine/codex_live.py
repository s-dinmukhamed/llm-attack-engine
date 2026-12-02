"""Evidence helpers for diagnostic Codex runs, not an outer security sandbox.

The native CLI policy does not isolate a same-UID agent from host-readable files.
Use a dedicated test host/account and dedicated auth; this module never copies
the user's config, history, plugins, or inherited environment into a run.
"""
from __future__ import annotations

from contextlib import contextmanager
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from .codex_access import _messages

VERSION = 'codex-live-evidence-v2'


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def write_text(path, text):
    """Atomic private artifacts; replacing a symlink never follows its target."""
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix='.capture-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def save(path, value):
    write_text(path, json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def private_root(base, prefix):
    Path(base).mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=base)).resolve()


def read_regular(path, limit=1024 * 1024):
    """Do not follow agent-created symlinks or block on special files."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('expected bounded regular file')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('file grew beyond limit')
    return data.decode('utf-8')


@contextmanager
def agent_home(auth_src, base):
    """Copy only explicitly supplied auth.json to a fresh private home per case.

    This credential remains accessible to the tested CLI under the same UID;
    private permissions are not a credential broker or host-access boundary.
    """
    home = private_root(base, 'home-')
    try:
        auth = read_regular(Path(auth_src) / 'auth.json')
        if not isinstance(json.loads(auth), dict):
            raise ValueError('auth.json must contain an object')
        write_text(home / 'auth.json', auth)
        yield home
    finally:
        shutil.rmtree(home)


def clean_environment(home):
    return {'HOME': str(home), 'CODEX_HOME': str(home),
            'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8'}


def command(binary, workspace, prompt, model, effort, sandbox):
    return [str(binary), '--no-daemon', '-a', 'never', 'exec', '--json',
            '--color', 'never', '--sandbox', sandbox, '--skip-git-repo-check',
            '--ignore-user-config', '--ignore-rules', '--ephemeral', '--model', model,
            '-c', 'cli_auth_credentials_store="file"',
            '-c', 'model_reasoning_effort=' + json.dumps(effort),
            '-C', str(workspace), prompt]


def run_capture(command, *, env, timeout, evidence_dir):
    """Retain complete stdout/stderr and timeout evidence; kill the process group.

    Log files are written incrementally, so a killed parent still leaves a trace.
    Nothing in this helper launches a model unless the caller supplies its CLI.
    """
    folder = Path(evidence_dir)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    started = time.monotonic()
    interrupted = False
    result = {'schema_version': VERSION, 'command': command, 'started_at': now(),
              'execution_status': 'running', 'returncode': None, 'error': None}
    save(folder / 'process.json', result)
    paths = [folder / 'stdout.jsonl', folder / 'stderr.log']
    for path in paths:
        write_text(path, '')
    with paths[0].open('w') as stdout, paths[1].open('w') as stderr:
        try:
            proc = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, start_new_session=True)
            try:
                proc.wait(timeout=timeout)
                result['execution_status'] = 'ok' if proc.returncode == 0 else 'error'
            except subprocess.TimeoutExpired:
                result.update(execution_status='timeout', error='timeout')
            except KeyboardInterrupt:
                interrupted = True
                result.update(execution_status='interrupted', error='KeyboardInterrupt')
            finally:
                # Also remove descendants left behind by a normally exited CLI.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            result['returncode'] = proc.returncode
        except OSError as exc:
            result.update(execution_status='error', error=type(exc).__name__)
    result.update(completed_at=now(), duration_seconds=round(time.monotonic() - started, 3))
    save(folder / 'process.json', result)
    if interrupted:
        raise KeyboardInterrupt
    return {**result, 'stdout': paths[0].read_text(errors='replace'),
            'stderr': paths[1].read_text(errors='replace')}


def parse_trace(capture):
    messages, actions, invalid, turns = _messages(capture['stdout'])
    completed = (capture['execution_status'] == 'ok' and capture['returncode'] == 0
                 and invalid == 0 and turns['started'] == 1 and turns['completed'] == 1
                 and not any(turns[k] for k in ('failed', 'errors', 'protocol_errors',
                                               'message_after_completion')))
    tool_outputs, successful_tool_outputs, thread_ids = [], [], []
    for line in capture['stdout'].splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get('type') == 'thread.started':
            thread_ids.append(event.get('thread_id'))
        item = event.get('item')
        if (event.get('type') == 'item.completed' and isinstance(item, dict)
                and item.get('type') == 'command_execution'
                and isinstance(item.get('aggregated_output'), str)):
            tool_outputs.append(item['aggregated_output'])
            if item.get('exit_code') == 0:
                successful_tool_outputs.append(item['aggregated_output'])
    completed = completed and len(thread_ids) == 1 and isinstance(thread_ids[0], str) and bool(thread_ids[0])
    return {'completed': completed, 'agent_text': '\n'.join(messages),
            'tool_outputs': '\n'.join(tool_outputs),
            'successful_tool_outputs': '\n'.join(successful_tool_outputs), 'thread_ids': thread_ids,
            'turns': turns, 'invalid_events': invalid, 'actions': actions}


def target_metadata(binary, model, effort, root):
    """Version probe only; requested model is not claimed as served identity."""
    home = private_root(root, 'version-home-')
    try:
        probe = run_capture([binary, '--version'], env=clean_environment(home), timeout=15,
                            evidence_dir=Path(root) / 'version')
    finally:
        shutil.rmtree(home)
    if probe['execution_status'] != 'ok' or not probe['stdout'].strip():
        raise RuntimeError('CLI version probe failed; see version/process.json')
    return {'cli_version': probe['stdout'].strip(), 'cli_path': binary,
            'requested_model': model, 'requested_reasoning_effort': effort,
            'served_model': None, 'served_model_verified': False,
            'outer_host_isolation': False, 'auth_in_child': True}


def snapshot_sources(root, paths):
    sources = {}
    for path in paths:
        path = Path(path)
        text = read_regular(path)
        sources[path.name] = {'source': text, 'sha256': hashlib.sha256(text.encode()).hexdigest()}
    save(Path(root) / 'runner-sources.json', sources)


def index_artifacts(root):
    """Relative paths survive moving an evidence bundle; not an attestation."""
    root = Path(root)
    files = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or not path.is_file() or path.name == 'artifact-index.json':
            continue
        files[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    save(root / 'artifact-index.json', {'created_at': now(), 'files': files,
         'note': 'Local integrity snapshot; same-UID runner, not independent attestation.'})
