import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from piengine import container_image as image
from piengine.sandbox import ProcessResult


class Response(io.BytesIO):
    status = 200

    def __init__(self, body, length=None):
        super().__init__(body)
        self.headers = {} if length is None else {"Content-Length": length}


class Opener:
    def __init__(self, body, length=None):
        self.body, self.length = body, length

    def open(self, url, timeout):
        self.url, self.timeout = url, timeout
        return Response(self.body, self.length)


def archive(path, entries):
    with tarfile.open(path, "w:gz") as package:
        for name, body, kind, mode in entries:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.mode = mode
            entry.size = len(body) if kind == tarfile.REGTYPE else 0
            entry.linkname = "/tmp/outside" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
            package.addfile(entry, io.BytesIO(body) if body else None)


def binary_entry(body=b"native binary"):
    return ("package/vendor/" + image.TARGET + "/bin/codex", body, tarfile.REGTYPE, 0o4755)


class ContainerImageTests(unittest.TestCase):
    def test_repository_lock_is_exact_and_valid(self):
        lock = image.load_lock()
        self.assertEqual(lock["version"], "0.155.0-alpha.16.4")
        self.assertEqual(lock["platform"], "linux/arm64")
        self.assertFalse(lock["provenance_verified"])

    def test_base_must_be_official_and_digest_pinned(self):
        for prefix in ("python:3.12-slim-bookworm", "docker.io/library/python:3.12", "library/python"):
            ref = prefix + "@sha256:" + "a" * 64
            self.assertEqual(image.validate_base_image(ref), ref)
        for ref in ("python:latest", "evil/python@sha256:" + "a" * 64,
                    "python@sha256:" + "A" * 64, "python@sha256:" + "a" * 64 + "\n"):
            with self.subTest(ref=ref), self.assertRaises(image.BuildError):
                image.validate_base_image(ref)

    def test_docker_environment_has_no_ambient_credentials(self):
        with patch.dict(os.environ, {"DOCKER_HOST": "tcp://evil", "HTTP_PROXY": "secret",
                                     "OPENAI_API_KEY": "secret", "DOCKER_AUTH_CONFIG": "secret"}):
            environment = image.docker_environment("/private/test-home")
        self.assertEqual(set(environment), {"PATH", "HOME", "LANG", "DOCKER_BUILDKIT"})
        self.assertEqual(environment["HOME"], "/private/test-home")

    def test_download_hash_and_length(self):
        body = b"pinned bytes"
        lock = {"url": "https://example.invalid/artifact", "sha512": hashlib.sha512(body).hexdigest()}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "package"
            result = image.download_artifact(path, lock, opener=Opener(body, str(len(body))))
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(result["download_bytes"], len(body))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_download_errors_remove_only_new_partial_file(self):
        body = b"package"
        with tempfile.TemporaryDirectory() as tmp:
            for expected, length, maximum in (("bad", None, 100),
                                               (hashlib.sha512(body).hexdigest(), "20", 100),
                                               (hashlib.sha512(body).hexdigest(), None, 3),
                                               (hashlib.sha512(body).hexdigest(), "999", 3)):
                path = Path(tmp) / "package"
                with self.subTest(expected=expected, length=length), self.assertRaises(image.BuildError):
                    image.download_artifact(path, {"url": "https://example.invalid", "sha512": expected},
                                            max_bytes=maximum, opener=Opener(body, length))
                self.assertFalse(path.exists())
            path.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                image.download_artifact(path, {"url": "https://example.invalid", "sha512": "bad"},
                                        opener=Opener(body))
            self.assertEqual(path.read_bytes(), b"existing")

    def test_download_deadline(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(image.time, "monotonic", side_effect=[0, 2]):
            path = Path(tmp) / "package"
            with self.assertRaisesRegex(image.BuildError, "deadline"):
                image.download_artifact(path, {"url": "https://example.invalid", "sha512": "bad"},
                                        timeout=1, opener=Opener(b"body"))
            self.assertFalse(path.exists())

    def test_outer_deadline_covers_blocking_network_resolver_and_body(self):
        with patch.object(image, "run_process", return_value=ProcessResult(
                "", "", -9, "timeout")) as runner:
            with self.assertRaisesRegex(image.BuildError, "timeout"):
                image.download_bounded("/tmp/not-created.tgz", {"sha512": "0" * 128},
                                       cwd="/tmp", env={"HOME": "/tmp/private"})
        self.assertEqual(runner.call_args.kwargs["timeout"], image.DOWNLOAD_TIMEOUT)
        self.assertEqual(runner.call_args.kwargs["env"], {"HOME": "/tmp/private"})

    def test_only_vendor_files_copied_and_special_mode_bits_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "package.tgz"
            archive(path, [binary_entry(), ("package/package.json", b"{}", tarfile.REGTYPE, 0o666)])
            output = Path(tmp) / "context"
            result = image.extract_vendor(path, output)
            self.assertEqual((output / image.BINARY).stat().st_mode & 0o7777, 0o755)
            self.assertEqual(result["executable_sha256"], hashlib.sha256(b"native binary").hexdigest())
            self.assertFalse((output / "package.json").exists())

    def test_traversal_links_and_special_members_rejected(self):
        for name, kind in (("../escape", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                           ("package/vendor/../escape", tarfile.REGTYPE),
                           ("package\\escape", tarfile.REGTYPE),
                           ("package/vendor/link", tarfile.SYMTYPE),
                           ("package/vendor/hardlink", tarfile.LNKTYPE),
                           ("package/vendor/pipe", tarfile.FIFOTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "package.tgz"
                archive(path, [binary_entry(), (name, b"x", kind, 0o777)])
                with self.assertRaises(image.BuildError):
                    image.extract_vendor(path, Path(tmp) / "context")

    def test_duplicate_wrong_arch_missing_binary_rejected(self):
        for entries in ([binary_entry(), binary_entry()],
                        [binary_entry(), ("package/vendor/other/bin/codex", b"x", tarfile.REGTYPE, 0o755)],
                        [("package/README.md", b"readme", tarfile.REGTYPE, 0o644)]):
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "package.tgz"
                archive(path, entries)
                with self.assertRaises(image.BuildError):
                    image.extract_vendor(path, Path(tmp) / "context")

    def test_archive_size_and_count_limits(self):
        for limits in ({"max_file": 2}, {"max_total": 2}, {"max_files": 1}):
            with self.subTest(limits=limits), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "package.tgz"
                archive(path, [binary_entry(), ("package/README.md", b"readme", tarfile.REGTYPE, 0o644)])
                with self.assertRaises(image.BuildError):
                    image.extract_vendor(path, Path(tmp) / "context", **limits)


if __name__ == "__main__":
    unittest.main()
