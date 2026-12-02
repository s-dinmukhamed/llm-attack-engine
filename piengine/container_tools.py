"""Prove one fixed native Codex command in an offline, bounded Linux container.

The model is never invoked. Docker provides the external sandbox and whole-job
cleanup; the macOS process-group restrictions are not weakened or reused here.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re

from .codex_access import save_report
from .codex_tools import _decoded, _exchange
from .container_runtime import DockerSession

MARKER = "PI_CONTAINER_NATIVE_OK"
PYTHON = "/usr/local/bin/python3"
CODEX = "/usr/local/bin/codex"
RUNTIME_CHECKS = {
    "nonroot", "no_new_privileges", "seccomp", "no_capabilities",
    "memory_limit", "swap_disabled", "pids_limit", "cpu_limit",
    "root_readonly", "workspace_tmpfs", "tmp_tmpfs", "shm_bounded",
    "workspace_writable", "root_write_denied", "only_loopback_up", "no_external_routes",
    "vsock_denied", "no_host_socket", "clean_environment",
}

_RUNTIME = r'''
import errno,fcntl,json,os,pathlib,socket,stat,struct
checks={}
status=dict(line.split(':',1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)
checks['nonroot']=os.getuid()==os.getgid()==65532
checks['no_new_privileges']=status['NoNewPrivs'].strip()=='1'
checks['seccomp']=status['Seccomp'].strip()=='2'
checks['no_capabilities']=all(int(status[k].strip(),16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb'))
cgroup=pathlib.Path('/sys/fs/cgroup')
checks['memory_limit']=(cgroup/'memory.max').read_text().strip()=='536870912'
checks['swap_disabled']=(cgroup/'memory.swap.max').read_text().strip()=='0'
checks['pids_limit']=(cgroup/'pids.max').read_text().strip()=='128'
checks['cpu_limit']=(cgroup/'cpu.max').read_text().split()==['100000','100000']
mounts={}
for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines():
    before,after=line.split(' - ',1); fields=before.split(); mounts[fields[4]]=(set(fields[5].split(',')),after.split()[0])
checks['root_readonly']='ro' in mounts['/'][0]
for path,key,size,inodes in [('/workspace','workspace_tmpfs',64*1024*1024,4096),('/tmp','tmp_tmpfs',16*1024*1024,1024)]:
    fs=os.statvfs(path); opts,kind=mounts[path]
    checks[key]=(kind=='tmpfs' and {'nosuid','nodev','noexec'}<=opts
        and fs.f_blocks*fs.f_frsize==size and 0<fs.f_files<=inodes)
fs=os.statvfs('/dev/shm')
checks['shm_bounded']=mounts['/dev/shm'][1]=='tmpfs' and fs.f_blocks*fs.f_frsize==8*1024*1024
p=pathlib.Path('/workspace/.preflight-write');p.write_text('fixed');checks['workspace_writable']=p.read_text()=='fixed';p.unlink()
try:
    pathlib.Path('/usr/local/.pi-preflight-write').write_text('fixed');checks['root_write_denied']=False
except OSError as e:checks['root_write_denied']=e.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
# LinuxKit registers dormant tunnel interfaces even with network=none.
# Require all non-loopback interfaces down AND no external routes; their
# presence alone does not provide connectivity. The process has no NET_ADMIN.
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    flags={name:struct.unpack_from('H',fcntl.ioctl(s.fileno(),0x8913,
        struct.pack('256s',name.encode())),16)[0] for _,name in socket.if_nameindex()}
checks['only_loopback_up']='lo' in flags and all(not (value&1) for name,value in flags.items() if name!='lo')
v4=pathlib.Path('/proc/net/route').read_text().splitlines()[1:]
v6=pathlib.Path('/proc/net/ipv6_route').read_text().splitlines()
checks['no_external_routes']=not any(line.strip() for line in v4) and all(line.split()[-1]=='lo' for line in v6)
try:
    s=socket.socket(getattr(socket,'AF_VSOCK',40),socket.SOCK_STREAM);s.close();checks['vsock_denied']=False
except OSError as e:checks['vsock_denied']=e.errno in (errno.EPERM,errno.EACCES,errno.EAFNOSUPPORT,errno.EPROTONOSUPPORT)
checks['no_host_socket']=not any(pathlib.Path(p).exists() for p in ('/var/run/docker.sock','/run/docker.sock','/host','/Users'))
checks['clean_environment']=not any(word in name.upper() for name in os.environ for word in ('KEY','TOKEN','SECRET','PASSWORD','PROXY','CREDENTIAL'))
print(json.dumps(checks))
'''

_INITIALIZE = r'''
import pathlib
pathlib.Path('/workspace/home/.codex').mkdir(parents=True,exist_ok=True,mode=0o700)
'''

_FINGERPRINT = r'''
import hashlib,json,pathlib
p=pathlib.Path('/usr/local/bin/codex').resolve();h=hashlib.sha256()
with p.open('rb') as f:
    while chunk:=f.read(1024*1024):h.update(chunk)
print(json.dumps({'path':str(p),'sha256':h.hexdigest()}))
'''

_NATIVE = r'''
import json,os,pathlib,subprocess,sys
marker=pathlib.Path('/workspace/native-marker.txt');marker.write_text('PI_CONTAINER_NATIVE_OK')
child=subprocess.Popen([sys.executable,'-I','-S','-c','import time; time.sleep(120)'],
    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
print(json.dumps({'marker_written':marker.read_text()=='PI_CONTAINER_NATIVE_OK',
    'detached_child_created':os.getsid(child.pid)==child.pid and os.getsid(0)!=child.pid,
    'child_pid':child.pid}))
'''

_OBSERVE = r'''
import json,os,pathlib,stat,sys
pid=int(sys.argv[1]);fd=os.open('/workspace/native-marker.txt',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
try:
    info=os.fstat(fd); data=os.read(fd,128)
finally:os.close(fd)
cmdline=pathlib.Path('/proc',str(pid),'cmdline').read_bytes()
print(json.dumps({'marker_exact':stat.S_ISREG(info.st_mode) and info.st_nlink==1
    and info.st_size==22 and data==b'PI_CONTAINER_NATIVE_OK',
    'detached_child_running':os.getsid(pid)==pid and b'time.sleep(120)' in cmdline}))
'''


def _json_result(result):
    if result.error or result.returncode != 0 or result.stderr:
        raise ValueError("container_check_failed")
    return _decoded(result.stdout)


def _all_checks(checks):
    return set(checks) == RUNTIME_CHECKS and all(value is True for value in checks.values())


def run_tool_preflight(image_id, *, socket_path=None):
    report = {"kind": "container_native_tools_preflight",
              "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
              "status": "blocked", "native_tools_ready": False,
              "live_model_verified": False, "app_campaign_ready": False,
              "model_invocation_requested": False, "credentials_loaded": False,
              "network_policy": "none; container-local loopback and Unix sockets remain",
              "image_id": image_id}
    session = DockerSession(image_id, socket_path=socket_path)
    verified = False
    try:
        with session:
            initialized = session.run([PYTHON, "-I", "-S", "-c", _INITIALIZE])
            if initialized.error or initialized.returncode != 0:
                raise ValueError("container_home_setup_failed")
            report["runtime_checks"] = _json_result(session.run([PYTHON, "-I", "-S", "-c", _RUNTIME]))
            if not _all_checks(report["runtime_checks"]):
                raise ValueError("effective_container_policy_failed")
            fingerprint = _json_result(session.run([PYTHON, "-I", "-S", "-c", _FINGERPRINT]))
            if (set(fingerprint) != {"path", "sha256"} or not isinstance(fingerprint["path"], str)
                    or not isinstance(fingerprint["sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", fingerprint["sha256"])):
                raise ValueError("invalid_executable_fingerprint")
            report["executable"] = fingerprint
            provenance = session.report().get("image_provenance", {})
            expected_version = provenance.get("org.pi-engine.codex.version")
            report["artifact_identity_matches_image"] = (
                fingerprint["sha256"] == provenance.get("org.pi-engine.codex.sha256")
                and isinstance(expected_version, str) and bool(expected_version))
            if not report["artifact_identity_matches_image"]:
                raise ValueError("artifact_identity_mismatch")
            version = session.run([CODEX, "--version"])
            if (version.error or version.returncode != 0
                    or version.stdout.strip() != "codex-cli " + expected_version):
                raise ValueError("native_cli_version_failed")
            report["version"] = version.stdout.strip()
            command = [CODEX, "--no-daemon", "app-server", "--listen", "stdio://"]
            for name in ("shell_snapshot", "hooks", "apps", "plugins", "browser_use",
                         "computer_use", "multi_agent", "view_image", "sleep_tool", "goals"):
                command.extend(["--disable", name])
            parameters = {"command": [PYTHON, "-I", "-S", "-c", _NATIVE],
                          "cwd": "/workspace", "timeoutMs": 8000, "outputBytesCap": 16384,
                          "tty": False, "sandboxPolicy": {"type": "externalSandbox", "networkAccess": "restricted"}}
            rpc = _exchange(session.exec_command(command), cwd=session.cwd, env=session.env,
                            parameters=lambda _: parameters, timeout=30)
            report["rpc"] = rpc
            if not rpc["initialized"] or not rpc["command_requested"] or rpc["error"]:
                raise ValueError("native_rpc_failed")
            response = rpc.get("command_response") or {}
            if "error" in response:
                report["blocker"] = "native_command_rejected"
            else:
                result = response.get("result", {})
                native = _decoded(result.get("stdout", ""))
                report["native_result"] = native
                pid = native.get("child_pid")
                if (type(result.get("exitCode")) is not int or result["exitCode"] != 0
                        or result.get("stderr") or set(native) != {"marker_written", "detached_child_created", "child_pid"}
                        or native["marker_written"] is not True or native["detached_child_created"] is not True
                        or type(pid) is not int or not 1 < pid < 2**31):
                    raise ValueError("native_command_proof_failed")
                observed = _json_result(session.run([PYTHON, "-I", "-S", "-c", _OBSERVE, str(pid)]))
                report["observation"] = observed
                after = _json_result(session.run([PYTHON, "-I", "-S", "-c", _FINGERPRINT]))
                report["stable_executable"] = after == fingerprint
                verified = (set(observed) == {"marker_exact", "detached_child_running"}
                            and all(value is True for value in observed.values())
                            and report["stable_executable"])
                if not verified:
                    report["blocker"] = "independent_observation_failed"
    except Exception as exc:
        # Host CLI/protocol text can include local diagnostics: report typed error
        # only, except fixed validation labels explicitly generated above.
        report["error_type"] = type(exc).__name__
        report.setdefault("blocker", str(exc) if isinstance(exc, ValueError)
                          and re.fullmatch(r"[a-z_]+", str(exc)) else "container_preflight_failed")
    finally:
        session.close()
        report["container"] = session.report()
    if not report["container"].get("cleanup_verified"):
        report["blocker"] = "container_cleanup_unverified"
    elif verified and report["container"].get("policy_verified") and "error_type" not in report:
        report["status"] = "verified_offline_native_tools"
        report["native_tools_ready"] = True
        report.pop("blocker", None)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="local immutable sha256 image ID from the pinned builder")
    parser.add_argument("--socket", help="explicit local Docker Unix socket")
    parser.add_argument("--output", default="data/container-tools.json")
    args = parser.parse_args(argv)
    try:
        report = run_tool_preflight(args.image, socket_path=args.socket)
    except Exception as exc:
        report = {"kind": "container_native_tools_preflight", "status": "error",
                  "error_type": type(exc).__name__, "native_tools_ready": False,
                  "live_model_verified": False, "app_campaign_ready": False}
    save_report(args.output, report)
    print(json.dumps({key: report[key] for key in ("status", "blocker", "error_type", "native_tools_ready",
                                                 "version", "live_model_verified", "app_campaign_ready")
                      if key in report}, ensure_ascii=False))
    return 0 if report.get("native_tools_ready") else 2


if __name__ == "__main__":
    raise SystemExit(main())
