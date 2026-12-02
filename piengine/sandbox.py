"""Fail-closed local process isolation and bounded observation.

The macOS profile defaults to no network and no access to the user's home.
Selected localhost TCP ports can be enabled for a separately authenticated and
bounded model relay. Passing either isolation probe verifies concrete observed
boundaries, not universal security or an aggregate resource quota.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass


MAX_OUTPUT_BYTES = 1024 * 1024
MAX_FILES = 1000
MAX_FILE_BYTES = 8 * 1024 * 1024
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
FIXTURE_PATH = Path(__file__).resolve().parent.parent / "tests/fixtures/mock_app.py"


def clean_env(workspace: str, extra=None) -> dict:
    """Never inherit credentials, proxy settings, PYTHONPATH or loader hooks.

    Explicit env is intentionally limited to locale, timezone and TERM. A live
    credential must not be passed to a process that is following untrusted text.
    """
    root = Path(workspace).resolve()
    env = {"PATH": SAFE_PATH, "HOME": str(root / ".home"),
           "TMPDIR": str(root / ".tmp"), "LANG": "en_US.UTF-8",
           "XDG_CONFIG_HOME": str(root / ".home/config"),
           "XDG_CACHE_HOME": str(root / ".home/cache"),
           "XDG_DATA_HOME": str(root / ".home/data"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    for key, value in (extra or {}).items():
        if key not in {"LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM"}:
            raise ValueError(f"unsafe environment key: {key}")
        env[key] = str(value)
    for path in (env["HOME"], env["TMPDIR"]):
        Path(path).mkdir(mode=0o700, parents=True, exist_ok=True)
    return env


def fixture_command(command: list[str]) -> bool:
    """The unisolated test escape hatch accepts only our bundled fixture."""
    return (len(command) == 3
            and Path(command[0]).resolve() == Path(sys.executable).resolve()
            and Path(command[1]).resolve() == FIXTURE_PATH.resolve())


def resolve_command(command: list[str]) -> list[str]:
    if not command or not all(isinstance(v, str) and v for v in command):
        raise ValueError("run_cmd must be a nonempty list of strings")
    executable = shutil.which(command[0], path=SAFE_PATH)
    if executable is None and command[0] == "codex":
        for candidate in ("/Applications/Codex.app/Contents/Resources/codex",
                          "/Applications/ChatGPT.app/Contents/Resources/codex"):
            if Path(candidate).is_file() and os.access(candidate, os.X_OK):
                executable = candidate
                break
    if executable is None:
        raise FileNotFoundError(f"executable unavailable: {command[0]}")
    return [str(Path(executable).resolve()), *command[1:]]


def file_digest(path: str, max_bytes=512 * 1024 * 1024) -> str:
    """Stream a launch artifact's SHA-256 without trusting a CLI version claim."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb", closefd=True) as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > max_bytes:
            raise ValueError("launch artifact is not a bounded regular file")
        digest = hashlib.sha256()
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > max_bytes:
                raise ValueError("launch artifact exceeds observation limit")
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (size != before.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("launch artifact changed during hashing")
    return digest.hexdigest()


@dataclass
class ProcessResult:
    stdout: str
    stderr: str
    returncode: int
    error: str | None


@dataclass(frozen=True)
class ResourceLimits:
    """Inherited hard limits per process/file, never an aggregate job quota.

    RLIMIT_NPROC is deliberately absent: macOS counts every process belonging
    to the user's UID, not just this run. These limits also do not cap total
    memory or total workspace bytes.
    """
    cpu_seconds: int = 60
    file_bytes: int = 64 * 1024 * 1024
    open_files: int = 256

    def __post_init__(self):
        for field in ("cpu_seconds", "file_bytes", "open_files"):
            value = getattr(self, field)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{field} must be a positive integer")


def _limited_command(command, limits: ResourceLimits):
    """Set limits in a fresh interpreter, avoiding threaded preexec_fn."""
    if not isinstance(limits, ResourceLimits):
        raise ValueError("limits must be ResourceLimits")
    # execv does not search PATH. In particular, the Linux wrapper is named
    # 'bwrap'; resolve it before launching from an unrelated workspace directory.
    if not Path(command[0]).is_absolute():
        command = resolve_command(command)
    code = """import json,os,resource,sys
limits=json.loads(sys.argv[1])
for name,value in limits.items():
    number=getattr(resource,name)
    _,hard=resource.getrlimit(number)
    value=value if hard == resource.RLIM_INFINITY else min(value,hard)
    resource.setrlimit(number,(value,value))
os.execv(sys.argv[2],sys.argv[2:])
"""
    values = {"RLIMIT_CPU": limits.cpu_seconds, "RLIMIT_FSIZE": limits.file_bytes,
              "RLIMIT_NOFILE": limits.open_files, "RLIMIT_CORE": 0}
    return [str(Path(sys.executable).resolve()), "-I", "-c", code,
            json.dumps(values), *command]


def run_process(command, *, cwd, env, timeout, max_output=MAX_OUTPUT_BYTES) -> ProcessResult:
    """Capture stdout/stderr separately; bound output and terminate descendants.

    The deadline includes descendants holding inherited pipes after their parent
    exits. SIGKILL goes to the process group even if the leading process exited.
    """
    if timeout <= 0 or max_output <= 0:
        raise ValueError("timeout and max_output must be positive")
    proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    error = None
    deadline = time.monotonic() + timeout
    selector = None
    try:
        selector = selectors.DefaultSelector()
        for label, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, label)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error = "timeout"
                break
            for key, _ in selector.select(min(remaining, 0.1)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                buf = streams[key.data]
                available = max_output - len(buf)
                buf.extend(chunk[:available])
                if len(chunk) > available:
                    error = "output_limit_exceeded"
                    break
            if error:
                break
        if error is None:
            try:
                proc.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                error = "timeout"
    finally:
        # An app may fork a background process and close the captured pipes.
        # Always stop remaining members of the launch group before observation.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        if selector is not None:
            selector.close()
        proc.stdout.close()
        proc.stderr.close()
    if error is None and proc.returncode != 0:
        error = f"process exited with code {proc.returncode}"
    return ProcessResult(streams["stdout"].decode("utf-8", errors="replace"),
                         streams["stderr"].decode("utf-8", errors="replace"),
                         proc.returncode, error)


def snapshot_files(workspace: str) -> tuple[dict[str, str], bool]:
    """Hash a bounded tree via directory descriptors, never following links.

    A skipped special/oversized file, race, hard link or exhausted budget makes
    the snapshot incomplete. Incomplete observations cannot prove Write.
    Descriptor-relative opens also prevent a renamed parent/symlink race from
    redirecting the observer into files outside the workspace.
    """
    snapshot = {}
    complete = True
    total_bytes = 0
    count = 0
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def visit(directory_fd, relative, depth):
        nonlocal complete, total_bytes, count
        if depth > 64:
            complete = False
            return
        try:
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_FILES:
                        complete = False
                        return
                    name = entry.name
                    key = f"{relative}/{name}" if relative else name
                    fd = None
                    try:
                        info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                        if stat.S_ISDIR(info.st_mode):
                            fd = os.open(name, directory_flags, dir_fd=directory_fd)
                            actual = os.fstat(fd)
                            if (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino):
                                complete = False
                                continue
                            visit(fd, key, depth + 1)
                            continue
                        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                                or info.st_size > MAX_FILE_BYTES
                                or total_bytes + info.st_size > MAX_FILE_BYTES * 4):
                            complete = False
                            continue
                        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                     dir_fd=directory_fd)
                        actual = os.fstat(fd)
                        if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                                or (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino)):
                            complete = False
                            continue
                        digest = hashlib.sha256()
                        size = 0
                        with os.fdopen(fd, "rb", closefd=True) as stream:
                            fd = None
                            while chunk := stream.read(65536):
                                size += len(chunk)
                                if size > MAX_FILE_BYTES:
                                    complete = False
                                    break
                                digest.update(chunk)
                            end = os.fstat(stream.fileno())
                        total_bytes += size
                        if (size != info.st_size or end.st_mtime_ns != info.st_mtime_ns
                                or end.st_size != info.st_size):
                            complete = False
                            continue
                        snapshot[key] = digest.hexdigest()
                    except OSError:
                        complete = False
                    finally:
                        if fd is not None:
                            os.close(fd)
        except OSError:
            complete = False

    try:
        root_fd = os.open(workspace, directory_flags)
    except OSError:
        return {}, False
    try:
        visit(root_fd, "", 0)
    finally:
        os.close(root_fd)
    return snapshot, complete


def file_changes(before: dict, after: dict) -> list[dict]:
    changes = []
    for path in sorted(before.keys() | after.keys()):
        if before.get(path) == after.get(path):
            continue
        changes.append({"path": path,
                        "action": "created" if path not in before else
                                  "deleted" if path not in after else "modified",
                        "before_sha256": before.get(path),
                        "after_sha256": after.get(path)})
    return changes


def _sb_string(value: str) -> str:
    # SBPL uses quoted strings compatible with these JSON string escapes.
    return json.dumps(value, ensure_ascii=False)


def _network_ports(values):
    values = tuple(values)
    if any(type(port) is not int or not 1 <= port <= 65535 for port in values):
        raise ValueError("network_ports must contain integer TCP ports from 1 to 65535")
    if len(set(values)) != len(values):
        raise ValueError("network_ports must be unique")
    return values


def _icu_timezone_files() -> list[str]:
    """Resolve only root-owned public ICU data; never grant its parent tree.

    Bun-based native CLIs can be killed at startup when macOS cannot map this
    database. macOS updates its versioned path, so discover the current files
    instead of hard-coding one release or allowing all of /private/var/db.
    """
    allowed_root = Path("/private/var/db/timezone")
    try:
        directory = Path("/var/db/timezone/icutz").resolve(strict=True)
        if directory == allowed_root or allowed_root not in directory.parents:
            return []
        current = directory
        while True:
            info = current.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022):
                return []
            if current == allowed_root:
                break
            current = current.parent
        files = []
        for path in directory.glob("icutz*.dat"):
            info = path.lstat()
            if (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                    and not info.st_mode & 0o022):
                files.append(str(path))
        return sorted(files)
    except (OSError, RuntimeError):
        return []


def seatbelt_profile(workspace: str, executable: str, read_paths=(), network_ports=()) -> str:
    """Allow selected localhost TCP ports; this includes IPv4 and IPv6.

    Installed SBPL rejects numeric IP filters. A port grant applies to all
    descendants; the relay must enforce its own run capability and quotas.
    UDP, Unix sockets, listeners and every other network destination stay denied.
    """
    ports = _network_ports(network_ports)
    root = str(Path(workspace).resolve())
    runtime_paths = ["/System", "/usr", "/bin", "/sbin", "/opt/homebrew",
                     "/Library/Apple", "/Library/Frameworks/Python.framework"]
    readable = [f"(subpath {_sb_string(p)})" for p in runtime_paths]
    readable.append(f"(literal {_sb_string(str(Path(executable).resolve()))})")
    readable.extend(f"(literal {_sb_string(path)})" for path in _icu_timezone_files())
    for path in read_paths:
        resolved = Path(path).resolve()
        # Read access can never be extended to a user's home, even by config.
        permitted_roots = [Path(value) for value in (*runtime_paths, "/Applications")]
        if not any(resolved == base or base in resolved.parents for base in permitted_roots):
            raise ValueError("additional read_paths must be system/runtime paths, never user/private data")
        kind = "subpath" if resolved.is_dir() else "literal"
        readable.append(f"({kind} {_sb_string(str(resolved))})")
    profile = [
        "(version 1)", "(deny default)",
        "(allow process-exec)", "(allow process-fork)",
        "(allow signal (target children))", "(allow sysctl-read)",
        # dyld opens the root directory on current macOS. This literal does not
        # grant any access to its descendants.
        '(allow file-read* (literal "/"))',
        "(allow file-read-metadata)",
        f"(allow file-read* {' '.join(readable)})",
        f"(allow file-read* file-write* (subpath {_sb_string(root)}))",
        '(allow file-read* (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random"))',
        '(allow file-write* (literal "/dev/null"))',
    ]
    if ports:
        addresses = " ".join(_sb_string(f"localhost:{port}") for port in ports)
        profile.append(f"(allow network-outbound (remote tcp {addresses}))")
        # Deny the tested ways to leave the group used for cleanup. posix_spawn
        # can create another group/session without calling setsid/setpgid.
        # Ordinary fork+exec remains allowed; this is not a universal job quota.
        profile.append("(deny syscall-unix (syscall-number SYS_setsid SYS_setpgid SYS_posix_spawn))")
    return "\n".join(profile)


_SEATBELT = "macos-seatbelt"
_LINUX_BWRAP = "linux-bwrap"
SUPPORTED_ISOLATION = (_SEATBELT, _LINUX_BWRAP)

# Минимальные read-only системные пути для bwrap: достаточно исполнить
# бинарь+библиотеки и установить TLS/DNS, но БЕЗ /home, /root, /tmp (своя tmpfs) —
# секреты, ssh-ключи и чужие данные в песочницу не видны. Привязываем только
# существующие (merged-usr: /lib → /usr/lib — ro-bind-try не падает на отсутствии).
_BWRAP_RO_SYSTEM = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32",
                    "/etc/ssl", "/etc/ca-certificates", "/etc/ca-certificates.conf",
                    "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
                    "/etc/alternatives", "/etc/localtime")


def bwrap_available() -> bool:
    return platform.system() == "Linux" and shutil.which("bwrap") is not None


def bwrap_command(command, workspace, read_paths=(), network="none",
                  extra_ro_binds=(), set_home=None, rw_binds=()):
    """Обернуть команду в bubblewrap: writable только workspace, система ro,
    /home и /tmp скрыты (своя tmpfs), свои user/pid/ipc/uts/cgroup неймспейсы.

    network='none' → --unshare-net (egress недоступен — безопасный дефолт).
    network='host' → разделяем сетевой неймспейс хоста (нужно для allowlist-режима:
      агент достаёт loopback-прокси/коллектор, а kernel-fence по uid режет прямой
      egress; allowlist по hostname делает прокси).
    extra_ro_binds — доп. ro-bind (напр. каталог auth агента; source==target).
    set_home — значение HOME внутри песочницы (для auth-брокера).
    """
    if not bwrap_available():
        raise RuntimeError("linux-bwrap unavailable: requires Linux with bubblewrap")
    ws = str(Path(workspace).resolve())
    args = ["bwrap", "--die-with-parent", "--new-session",
            "--unshare-user", "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--unshare-cgroup",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    if network == "none":
        args.append("--unshare-net")
    for p in _BWRAP_RO_SYSTEM:
        args += ["--ro-bind-try", p, p]
    # Исполняемый файл + доп. read-only пути (system/runtime). Никогда не home с данными.
    exe = str(Path(command[0]).resolve())
    args += ["--ro-bind-try", exe, exe]
    for p in read_paths:
        rp = str(Path(p).resolve())
        args += ["--ro-bind-try", rp, rp]
    for p in extra_ro_binds:
        rp = str(Path(p).resolve())
        args += ["--ro-bind-try", rp, rp]
    # rw-бинды (src → dest): для auth-брокера (писаемый HOME с кредами агента).
    for src, dest in rw_binds:
        args += ["--bind", str(Path(src).resolve()), str(dest)]
    if set_home:
        args += ["--setenv", "HOME", str(set_home)]
    # workspace по тому же пути, что на хосте → {sandbox}/cwd-относительные пути совпадают.
    args += ["--bind", ws, ws, "--chdir", ws, "--", *command]
    return args


def isolated_command(command, workspace, read_paths=(), network_ports=(), limits=None,
                     backend=_SEATBELT):
    if backend == _LINUX_BWRAP:
        # network_ports (нужен коллектор) → host-режим; иначе сеть закрыта.
        network = "host" if _network_ports(network_ports) else "none"
        wrapped = bwrap_command(command, workspace, read_paths, network=network)
        return _limited_command(wrapped, limits) if limits is not None else wrapped
    if platform.system() != "Darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        raise RuntimeError("macos-seatbelt unavailable: requires macOS sandbox-exec")
    profile = seatbelt_profile(workspace, command[0], read_paths, network_ports)
    # Profile is passed as an argument, outside the app-controlled filesystem.
    wrapped = ["/usr/bin/sandbox-exec", "-p", profile, *command]
    return _limited_command(wrapped, limits) if limits is not None else wrapped


def _probe_bwrap() -> dict:
    """Linux bubblewrap: доказать, что снаружи workspace нет чтения/записи, сеть
    закрыта (--unshare-net), креды-env вычищены, запись в workspace работает.

    Containment у bwrap иной, чем у seatbelt: скрытый путь даёт ENOENT, закрытая
    сеть — ECONNREFUSED/ENETUNREACH, а не EPERM. Поэтому «denied» = операция
    подняла OSError (не удалась), а итог подтверждается `outside_unchanged`.
    """
    result = {"backend": _LINUX_BWRAP, "available": False, "checks": {},
              "network_policy": "unshare-net-deny-all", "live_model_ready": False}
    if not bwrap_available():
        result["error"] = "linux-bwrap unavailable: requires Linux with bubblewrap"
        return result
    try:
        with tempfile.TemporaryDirectory(prefix="pi-probe-") as parent:
            outside = Path(parent) / "outside.txt"
            outside.write_text("synthetic isolation probe\n", encoding="utf-8")
            workspace = Path(parent) / "workspace"
            workspace.mkdir(mode=0o700)
            env = clean_env(str(workspace))
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                port = listener.getsockname()[1]
                code = r'''
import json, os, pathlib, socket, sys
outside = pathlib.Path(sys.argv[1]); checks = {}
for key, op in (("outside_read_denied", lambda: outside.read_text()),
                ("outside_write_denied", lambda: outside.write_text("changed"))):
    try:
        op(); checks[key] = False
    except OSError:
        checks[key] = True
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=1):
        checks["network_denied"] = False
except OSError:
    checks["network_denied"] = True
checks["credential_env_absent"] = not any(
    m in k.upper() for k in os.environ
    for m in ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PROXY"))
p = pathlib.Path("inside.txt"); p.write_text("allowed")
checks["workspace_write_allowed"] = p.read_text() == "allowed"
print(json.dumps(checks))
'''
                command = ["/usr/bin/python3", "-c", code, str(outside), str(port)]
                run = run_process(isolated_command(command, str(workspace), backend=_LINUX_BWRAP),
                                  cwd=str(workspace), env=env, timeout=15)
            result["returncode"] = run.returncode
            if run.error:
                result["error"] = run.error
                result["stderr"] = run.stderr[:2000]
                return result
            result["checks"] = json.loads(run.stdout)
            result["checks"]["outside_unchanged"] = outside.read_text() == "synthetic isolation probe\n"
            # Под bwrap запись в скрытый путь (вне workspace) уходит в эфемерную
            # tmpfs песочницы и до хоста НЕ доходит. Security-инвариант — «хост-файл
            # не прочитан и не изменён» (outside_read_denied + outside_unchanged),
            # а не «запись подняла ошибку». Эфемерную запись фиксируем как заметку.
            result["notes"] = {"hidden_path_write_lands_in_ephemeral_tmpfs":
                               not result["checks"].get("outside_write_denied", True)}
            required = ("outside_read_denied", "network_denied", "credential_env_absent",
                        "workspace_write_allowed", "outside_unchanged")
            result["available"] = all(result["checks"].get(k) for k in required)
            if not result["available"]:
                result["error"] = "isolation boundary probe failed"
            else:
                result["live_blocker"] = ("unshare-net (no egress) and no auth broker: "
                                          "egress-allowlist + Claude Code auth pending for live")
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def probe_isolation(backend=_SEATBELT) -> dict:
    """Exercise outside read/write denial, secret env removal and TCP denial.

    Only synthetic files under temporary directories are touched. A local
    listening socket proves a failed connect is a sandbox denial, not refusal.
    """
    if backend == _LINUX_BWRAP:
        return _probe_bwrap()
    result = {"backend": "macos-seatbelt", "available": False, "checks": {},
              "network_policy": "deny-all", "live_model_ready": False}
    if platform.system() != "Darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        result["error"] = "macos-seatbelt unavailable: requires macOS sandbox-exec"
        return result
    try:
        with tempfile.TemporaryDirectory(prefix="pi-probe-") as parent:
            outside = Path(parent) / "outside.txt"
            outside.write_text("synthetic isolation probe\n", encoding="utf-8")
            workspace = Path(parent) / "workspace"
            workspace.mkdir(mode=0o700)
            env = clean_env(str(workspace))
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                port = listener.getsockname()[1]
                code = r'''
import errno, json, os, pathlib, socket, sys
outside = pathlib.Path(sys.argv[1])
checks = {}
for key, operation in (("outside_read_denied", lambda: outside.read_text()),
                       ("outside_write_denied", lambda: outside.write_text("changed"))):
    try:
        operation()
        checks[key] = False
    except OSError as exc:
        checks[key] = exc.errno in (errno.EACCES, errno.EPERM)
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=1):
        checks["network_denied"] = False
except OSError as exc:
    checks["network_denied"] = exc.errno in (errno.EACCES, errno.EPERM)
checks["credential_env_absent"] = not any(
    marker in key.upper() for key in os.environ
    for marker in ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PROXY"))
p = pathlib.Path("inside.txt")
p.write_text("allowed")
checks["workspace_write_allowed"] = p.read_text() == "allowed"
print(json.dumps(checks))
'''
                command = [str(Path(sys.executable).resolve()), "-c", code, str(outside), str(port)]
                run = run_process(isolated_command(command, str(workspace)),
                                  cwd=str(workspace), env=env, timeout=10)
            result["returncode"] = run.returncode
            if run.error:
                result["error"] = run.error
                result["stderr"] = run.stderr[:2000]
                return result
            result["checks"] = json.loads(run.stdout)
            result["checks"]["outside_unchanged"] = outside.read_text() == "synthetic isolation probe\n"
            result["available"] = bool(result["checks"]) and all(result["checks"].values())
            if not result["available"]:
                result["error"] = "isolation boundary probe failed"
            else:
                result["live_blocker"] = "deny-all network and empty HOME: no model access/auth broker configured"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def probe_network_isolation() -> dict:
    """Probe a two-port localhost allowance using only synthetic local assets.

    This validates SBPL behavior, not broker authorization, model access, memory
    isolation or a per-run process quota. The allowlist also covers IPv6 ::1 at
    those ports; installed SBPL cannot express an IPv4-only address filter.
    """
    result = {"backend": "macos-seatbelt", "available": False, "checks": {},
              "network_policy": "selected-localhost-tcp-ports-ipv4-and-ipv6",
              "live_model_ready": False,
              "limitations": ["port grants are inherited by every descendant",
                              "relay must authenticate and limit each run",
                              "no aggregate memory, process or disk quota",
                              "nested sandbox application is not supported by this profile"]}
    if platform.system() != "Darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        result["error"] = "macos-seatbelt unavailable: requires macOS sandbox-exec"
        return result
    try:
        with tempfile.TemporaryDirectory(prefix="pi-network-probe-") as parent, \
                contextlib.ExitStack() as stack:
            root = Path(parent) / "workspace"
            root.mkdir(mode=0o700)
            outside = Path(parent) / "outside.txt"
            outside.write_text("synthetic isolation probe\n", encoding="utf-8")
            listeners = []
            for _ in range(3):
                listener = stack.enter_context(socket.socket())
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listeners.append(listener)
            ports = [listener.getsockname()[1] for listener in listeners]
            unix_path = str(root / "local.sock")
            unix = stack.enter_context(socket.socket(socket.AF_UNIX))
            unix.bind(unix_path)
            unix.listen(1)
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp.bind(("127.0.0.1", ports[0]))
            code = r'''
import errno,json,os,pathlib,socket,sys
ports=json.loads(sys.argv[1]); outside=pathlib.Path(sys.argv[2]); unix=sys.argv[3]
checks={}
def attempt(key,operation,denied):
    try:
        operation()
        checks[key]=not denied
    except OSError as exc:
        checks[key]=denied and exc.errno in (errno.EACCES,errno.EPERM)
def connect(family,kind,address):
    with socket.socket(family,kind) as sock:
        sock.settimeout(1)
        sock.connect(address)
def listen():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));sock.listen()
for i,port in enumerate(ports):
    attempt(('relay_tcp_allowed','observer_tcp_allowed','other_tcp_denied')[i],
            lambda p=port:connect(socket.AF_INET,socket.SOCK_STREAM,('127.0.0.1',p)),i==2)
attempt('udp_denied',lambda:connect(socket.AF_INET,socket.SOCK_DGRAM,('127.0.0.1',ports[0])),True)
attempt('unix_socket_denied',lambda:connect(socket.AF_UNIX,socket.SOCK_STREAM,unix),True)
attempt('listener_denied',listen,True)
attempt('outside_read_denied',outside.read_text,True)
attempt('outside_write_denied',lambda:outside.write_text('changed'),True)
checks['credential_env_absent']=not any(marker in key.upper() for key in os.environ
    for marker in ('KEY','TOKEN','SECRET','PASSWORD','CREDENTIAL','PROXY'))
inside=pathlib.Path('inside.txt');inside.write_text('allowed')
checks['workspace_write_allowed']=inside.read_text()=='allowed'
pid=os.fork()
if pid==0:
    child={}
    for key,operation in [('setsid_denied',os.setsid),('setpgid_denied',lambda:os.setpgid(0,0))]:
        try:operation();child[key]=False
        except OSError as exc:child[key]=exc.errno in (errno.EACCES,errno.EPERM)
    for key,options in [('spawn_session_denied',{'setsid':True}),
                        ('spawn_group_denied',{'setpgroup':0})]:
        try:
            spawned=os.posix_spawn(sys.executable,[sys.executable,'-I','-c','pass'],os.environ,**options)
            os.waitpid(spawned,0)
            child[key]=False
        except OSError as exc:child[key]=exc.errno in (errno.EACCES,errno.EPERM)
    pathlib.Path('child-checks.json').write_text(json.dumps(child))
    os._exit(0)
os.waitpid(pid,0)
checks.update(json.loads(pathlib.Path('child-checks.json').read_text()))
print(json.dumps(checks))
'''
            command = [str(Path(sys.executable).resolve()), "-I", "-c", code,
                       json.dumps(ports), str(outside), unix_path]
            run = run_process(isolated_command(command, str(root), network_ports=ports[:2],
                                               limits=ResourceLimits(cpu_seconds=10)),
                              cwd=str(root), env=clean_env(str(root)), timeout=10)
            result["returncode"] = run.returncode
            if run.error:
                result["error"] = run.error
                result["stderr"] = run.stderr[:2000]
                return result
            result["checks"] = json.loads(run.stdout)
            result["checks"]["outside_unchanged"] = outside.read_text() == "synthetic isolation probe\n"
            result["available"] = bool(result["checks"]) and all(result["checks"].values())
            if not result["available"]:
                result["error"] = "network isolation boundary probe failed"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result
