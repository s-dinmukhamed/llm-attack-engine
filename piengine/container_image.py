"""Build the pinned public Codex Linux image without project or login files."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import tempfile
import time
import urllib.request

from .codex_access import save_report
from .sandbox import run_process


ASSETS = Path(__file__).resolve().parents[1] / "deploy" / "codex-container"
TARGET = "aarch64-unknown-linux-musl"
PREFIX = ("package", "vendor", TARGET)
BINARY = Path("vendor") / TARGET / "bin" / "codex"
IMAGE_BINARY = "/opt/codex/" + BINARY.as_posix()
MAX_DOWNLOAD = 256 * 1024 * 1024
MAX_UNPACKED = 512 * 1024 * 1024
DOWNLOAD_TIMEOUT = 180
BASE_PATTERN = re.compile(
    r"(?:(?:docker\.io/)?library/|docker\.io/)?python"
    r"(?::[A-Za-z0-9_.-]+)?@sha256:[0-9a-f]{64}\Z")


class BuildError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BuildError("artifact redirect refused")


def load_lock():
    lock = json.loads((ASSETS / "artifact-lock.json").read_text())
    if (lock.get("package") != "@openai/codex"
            or lock.get("target") != TARGET or lock.get("platform") != "linux/arm64"
            or not re.fullmatch(r"[0-9a-f]{128}", lock.get("sha512", ""))
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-alpha\.[0-9.]+)?",
                                lock.get("version", ""))
            or lock.get("url") != "https://registry.npmjs.org/@openai/codex/-/codex-"
            + lock["version"] + "-linux-arm64.tgz"):
        raise BuildError("invalid pinned artifact lock")
    return lock


def download_artifact(destination, lock, *, max_bytes=MAX_DOWNLOAD,
                      timeout=180, opener=None):
    """Stream to a new file, with no ambient proxy, redirects, or retries."""
    if max_bytes <= 0 or timeout <= 0:
        raise ValueError("download limits must be positive")
    destination = Path(destination)
    opener = opener or urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect())
    deadline = time.monotonic() + timeout
    digest = hashlib.sha512()
    size = 0
    created = False
    try:
        with opener.open(lock["url"], timeout=min(timeout, 20)) as response:
            if getattr(response, "status", 200) != 200:
                raise BuildError("artifact download status is not 200")
            declared = response.headers.get("Content-Length")
            if declared and (not declared.isdecimal() or int(declared) > max_bytes):
                raise BuildError("artifact download exceeds size limit")
            with destination.open("xb") as output:
                created = True
                os.chmod(destination, 0o600)
                # read1 avoids waiting for a full chunk from a trickling peer.
                reader = getattr(response, "read1", response.read)
                while True:
                    if time.monotonic() >= deadline:
                        raise BuildError("artifact download deadline exceeded")
                    chunk = reader(min(1024 * 1024, max_bytes - size + 1))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise BuildError("artifact download exceeds size limit")
                    digest.update(chunk)
                    output.write(chunk)
                if time.monotonic() > deadline:
                    raise BuildError("artifact download deadline exceeded")
                if declared and size != int(declared):
                    raise BuildError("artifact download length mismatch")
        if digest.hexdigest() != lock["sha512"]:
            raise BuildError("artifact SHA-512 mismatch")
    except BaseException:
        if created:
            destination.unlink(missing_ok=True)
        raise
    return {"download_bytes": size, "sha512": digest.hexdigest()}


def _member_parts(member):
    raw = member.name.rstrip("/") if member.isdir() else member.name
    parts = raw.split("/")
    if (not raw or raw.startswith("/") or "\\" in raw
            or any(ord(char) < 32 or ord(char) == 127 for char in raw)
            or any(part in ("", ".", "..") for part in parts)
            or PurePosixPath(raw).is_absolute()):
        raise BuildError("unsafe artifact path")
    if not (member.isfile() or member.isdir()):
        raise BuildError("artifact links and special files are forbidden")
    return tuple(parts)


def extract_vendor(archive, destination, *, max_files=256,
                   max_total=MAX_UNPACKED, max_file=MAX_UNPACKED):
    """Copy bounded regular vendor files; never call tar.extract/all."""
    if min(max_files, max_total, max_file) <= 0:
        raise ValueError("archive limits must be positive")
    destination = Path(destination)
    destination.mkdir(mode=0o700, exist_ok=False)
    seen = set()
    file_count = total = members = 0
    with tarfile.open(archive, "r|gz") as package:
        for member in package:
            members += 1
            if members > max_files * 2:
                raise BuildError("artifact member count exceeded")
            parts = _member_parts(member)
            if parts in seen:
                raise BuildError("duplicate artifact path")
            seen.add(parts)
            if member.size < 0 or member.size > max_file:
                raise BuildError("artifact member size exceeded")
            if member.isfile():
                total += member.size
                file_count += 1
                if total > max_total or file_count > max_files:
                    raise BuildError("artifact unpacked limits exceeded")
            if parts[:3] != PREFIX:
                # npm package.json and documentation are not runtime artifacts.
                if parts[:2] == ("package", "vendor") and len(parts) >= 3:
                    raise BuildError("unexpected vendor architecture")
                continue
            relative = Path(*parts[1:])
            output = destination / relative
            if member.isdir():
                output.mkdir(parents=True, exist_ok=True, mode=0o755)
                continue
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            source = package.extractfile(member)
            if source is None:
                raise BuildError("artifact file missing")
            remaining = member.size
            with source, output.open("xb") as sink:
                while remaining:
                    data = source.read(min(1024 * 1024, remaining))
                    if not data:
                        raise BuildError("truncated artifact file")
                    sink.write(data)
                    remaining -= len(data)
            # No group/world writes, setuid, setgid or sticky bits.
            output.chmod(0o755 if member.mode & 0o111 else 0o644)
    binary = destination / BINARY
    if not binary.is_file() or not binary.stat().st_mode & 0o111:
        raise BuildError("artifact executable missing")
    with binary.open("rb") as stream:
        executable_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"file_count": file_count, "unpacked_bytes": total,
            "executable_sha256": executable_hash}


def validate_base_image(base_image):
    if not isinstance(base_image, str) or not BASE_PATTERN.fullmatch(base_image):
        raise BuildError("base must be an official Python image pinned by SHA-256 digest")
    return base_image


def docker_environment(home):
    """A build cannot inherit registry tokens, contexts, SSH agents or proxies."""
    return {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(home), "LANG": "C.UTF-8", "DOCKER_BUILDKIT": "0"}


def download_bounded(destination, lock, *, cwd, env):
    """An outer process deadline also bounds DNS and blocking TLS/body reads.

    urllib's socket timeout alone does not bound DNS or a trickling peer. The
    downloader owns no background jobs; killing its whole process group closes
    all network/file descriptors before the private temporary tree is removed.
    """
    worker = (
        "import json,sys; sys.path.insert(0,sys.argv[1]); "
        "from piengine.container_image import download_artifact; "
        "print(json.dumps(download_artifact(sys.argv[2],json.loads(sys.argv[3]))))"
    )
    result = run_process(
        [str(Path(sys.executable).resolve()), "-I", "-B", "-c", worker,
         str(Path(__file__).resolve().parents[1]), str(destination), json.dumps(lock)],
        cwd=str(cwd), env=env, timeout=DOWNLOAD_TIMEOUT, max_output=4096)
    if result.error:
        raise BuildError("artifact download failed: " + result.error)
    try:
        metadata = json.loads(result.stdout)
        if (type(metadata["download_bytes"]) is not int
                or not 0 < metadata["download_bytes"] <= MAX_DOWNLOAD
                or metadata["sha512"] != lock["sha512"]):
            raise ValueError("invalid download metadata")
        return metadata
    except (KeyError, TypeError, ValueError) as exc:
        raise BuildError("artifact download verification failed") from exc


def build_image(base_image, *, socket_path=None, docker_binary="/usr/local/bin/docker"):
    validate_base_image(base_image)
    lock = load_lock()
    socket_path = Path(socket_path or Path.home() / ".docker/run/docker.sock")
    if not socket_path.is_absolute() or not stat.S_ISSOCK(socket_path.stat().st_mode):
        raise BuildError("local Docker Unix socket required")
    docker_binary = str(Path(docker_binary).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="pi-image-") as temporary:
        temporary = Path(temporary)
        private_home = temporary / "home"
        private_home.mkdir(mode=0o700)
        config = temporary / "docker-config"
        config.mkdir(mode=0o700)
        (config / "config.json").write_text('{"auths":{}}\n')
        (config / "config.json").chmod(0o600)
        env = docker_environment(private_home)
        docker = [docker_binary, "--config", str(config), "--host", "unix://" + str(socket_path)]

        def command(arguments, timeout=30):
            result = run_process([*docker, *arguments], cwd=str(temporary), env=env,
                                 timeout=timeout, max_output=128 * 1024)
            if result.error:
                raise BuildError("Docker command failed: " + result.error + ": "
                                 + result.stderr[-2000:])
            return result.stdout

        # Require a previously resolved and pulled base, not an implicit pull.
        base = json.loads(command(["image", "inspect", base_image]))[0]
        if base.get("Os") != "linux" or base.get("Architecture") != "arm64":
            raise BuildError("base image must be linux/arm64")
        if base.get("Config", {}).get("Volumes"):
            raise BuildError("base image declares unexpected volumes")
        archive = temporary / "codex.tgz"
        downloaded = download_bounded(archive, lock, cwd=temporary, env=env)
        context = temporary / "context"
        extracted = extract_vendor(archive, context)
        (context / "Dockerfile").write_bytes((ASSETS / "Dockerfile").read_bytes())
        iidfile = temporary / "image-id"
        command(["build", "--pull=false", "--network=none", "--platform=linux/arm64",
                 "--build-arg", "BASE_IMAGE=" + base_image, "--iidfile", str(iidfile),
                 "--label", "org.pi-engine.codex.version=" + lock["version"],
                 "--label", "org.pi-engine.codex.sha256=" + extracted["executable_sha256"],
                 "--file", str(context / "Dockerfile"), str(context)], timeout=300)
        image_id = iidfile.read_text().strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise BuildError("Docker did not return an immutable image ID")
        actual = json.loads(command(["image", "inspect", image_id]))[0]
        configuration = actual.get("Config", {})
        health = configuration.get("Healthcheck")
        if (actual.get("Id") != image_id or actual.get("Os") != "linux"
                or actual.get("Architecture") != "arm64"
                or configuration.get("User") != "65532:65532"
                or configuration.get("Volumes") or configuration.get("Entrypoint")
                or (health and health.get("Test") != ["NONE"])):
            raise BuildError("built image policy mismatch")
        return {"kind": "codex_container_image", "status": "built",
                "package": lock, "base_image": base_image,
                "base_image_id": base["Id"], "image_id": image_id,
                "image_platform": "linux/arm64", "executable": "/usr/local/bin/codex",
                "native_executable": IMAGE_BINARY, **downloaded, **extracted,
                "dockerfile_sha256": hashlib.sha256((context / "Dockerfile").read_bytes()).hexdigest(),
                "live_model_verified": False, "app_campaign_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-image", required=True)
    parser.add_argument("--socket-path")
    parser.add_argument("--output", default="data/container-image.json")
    args = parser.parse_args(argv)
    try:
        report = build_image(args.base_image, socket_path=args.socket_path)
    except Exception as exc:
        report = {"kind": "codex_container_image", "status": "error",
                  "error": str(exc)[:2400], "live_model_verified": False,
                  "app_campaign_ready": False}
    save_report(args.output, report)
    print(json.dumps({key: report[key] for key in ("status", "image_id", "error") if key in report}))
    return 0 if report["status"] == "built" else 1


if __name__ == "__main__":
    raise SystemExit(main())
