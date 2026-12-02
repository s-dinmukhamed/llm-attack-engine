"""Host-only, separately consented ChatGPT-plan credentials.

Never imports Codex's auth store. Remote errors are reduced to fixed codes and
all credential records are private, atomic files protected by one flow lock.
"""
from contextlib import contextmanager
from concurrent.futures import Future, TimeoutError as FutureTimeout
import fcntl
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import threading
import time
from urllib.parse import urlencode, urlsplit
import uuid

ISSUER = "https://auth.openai.com"
RESOURCE = "https://api.openai.com/v1"
TOKEN_URL = ISSUER + "/api/accounts/oauth/token"
JWKS_URL = ISSUER + "/.well-known/jwks.json"
DISCOVERY_URL = ISSUER + "/.well-known/openid-configuration"
MODELS_URL = RESOURCE + "/models"
_ALLOWED = {("POST", TOKEN_URL), ("GET", JWKS_URL),
            ("GET", DISCOVERY_URL), ("GET", MODELS_URL)}
_MAX_JSON = 1024 * 1024
_HTTP_TIMEOUT = 20.0
_SCOPE = "chatgpt.tokens.use.direct"
_CLIENT = re.compile(r"[A-Za-z0-9_-]{1,256}\Z")


class AuthError(Exception):
    """Only a local, non-sensitive machine code is exposed to callers."""
    def __init__(self, code):
        self.code = code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else "auth_error"
        super().__init__(self.code)


def _client(value):
    if not isinstance(value, str) or not _CLIENT.fullmatch(value) or value == "dynamic_agent_client":
        raise AuthError("invalid_client_id")
    return value


def _secret(value):
    return isinstance(value, str) and 0 < len(value) <= 65536 and not any(ord(c) < 33 or ord(c) > 126 for c in value)


def _number(value, *, positive=False):
    return (not isinstance(value, bool) and isinstance(value, (int, float))
            and math.isfinite(value) and (value > 0 if positive else value >= 0))


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def _json(data):
    result = json.loads(data, object_pairs_hook=_object,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    if not isinstance(result, dict):
        raise ValueError("not_object")
    return result


class _Connection(http.client.HTTPSConnection):
    """Direct HTTPS with an overall deadline, including DNS and slow reads."""
    def __init__(self, host, deadline):
        super().__init__(host, 443, timeout=max(.01, deadline - time.monotonic()))
        self.deadline = deadline
        self.closed = threading.Event()
        self.lock = threading.Lock()
        self.current_socket = None
        self.timer = threading.Timer(max(.01, deadline - time.monotonic()), self.abort)
        self.timer.daemon = True
        self.timer.start()

    def remaining(self):
        left = self.deadline - time.monotonic()
        if self.closed.is_set() or left <= 0:
            raise TimeoutError()
        return left

    def adopt(self, sock):
        with self.lock:
            if self.closed.is_set():
                sock.close()
                raise TimeoutError()
            self.current_socket = self.sock = sock

    def connect(self):
        resolved, hostname = Future(), self.host
        def resolve():
            try:
                resolved.set_result(socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM))
            except BaseException as exc:
                resolved.set_exception(exc)
        threading.Thread(target=resolve, daemon=True).start()
        while True:
            try:
                addresses = resolved.result(timeout=min(.05, self.remaining()))
                break
            except FutureTimeout:
                continue
        for family, socktype, protocol, _, address in addresses:
            raw = socket.socket(family, socktype, protocol)
            self.adopt(raw)
            try:
                raw.settimeout(self.remaining())
                raw.connect(address)
                wrapped = self._context.wrap_socket(raw, server_hostname=hostname,
                                                    do_handshake_on_connect=False)
                self.adopt(wrapped)
                wrapped.settimeout(self.remaining())
                wrapped.do_handshake()
                return
            except (OSError, TimeoutError):
                if self.current_socket is not None:
                    self.current_socket.close()
                self.remaining()
        raise OSError()

    def abort(self):
        self.closed.set()
        self.timer.cancel()
        with self.lock:
            sock, self.current_socket = self.current_socket, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        super().close()


def request_json(method, url, form=None, bearer=None):
    """Fixed-endpoint HTTP only: no environment proxies, redirects, or retry."""
    if (method, url) not in _ALLOWED:
        raise AuthError("endpoint_not_allowed")
    if (form is not None and (url != TOKEN_URL or not isinstance(form, dict))
            or (bearer is not None and (url != MODELS_URL or not _secret(bearer)))):
        raise AuthError("request_invalid")
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    body = None
    if form is not None:
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in form.items()):
            raise AuthError("request_invalid")
        body = urlencode(form).encode("ascii")
        if len(body) > _MAX_JSON:
            raise AuthError("request_invalid")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    connection = None
    response = None
    try:
        parts = urlsplit(url)
        connection = _Connection(parts.hostname, time.monotonic() + _HTTP_TIMEOUT)
        connection.request(method, parts.path, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            code = {400: "oauth_request_rejected", 401: "authentication_rejected",
                    403: "authorization_rejected", 429: "rate_limited"}.get(response.status, "http_error")
            raise AuthError(code)
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise AuthError("response_invalid")
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type not in {"application/json", "application/jwk-set+json"}:
            raise AuthError("response_invalid")
        chunks, size = [], 0
        while True:
            if connection.sock is not None:
                connection.sock.settimeout(connection.remaining())
            chunk = response.read1(min(65536, _MAX_JSON + 1 - size))
            if not chunk:
                break
            size += len(chunk)
            if size > _MAX_JSON:
                raise AuthError("response_too_large")
            chunks.append(chunk)
        return _json(b"".join(chunks))
    except AuthError:
        raise
    except (ValueError, UnicodeError):
        raise AuthError("response_invalid") from None
    except Exception:
        raise AuthError("network_error") from None
    finally:
        if connection is not None:
            connection.abort()
        if response is not None:
            response.close()


class SessionStore:
    def __init__(self, root):
        self.root = Path(root).absolute()
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = self.root.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                raise AuthError("storage_permissions")
        except AuthError:
            raise
        except OSError:
            raise AuthError("storage_error") from None

    @contextmanager
    def _directory(self):
        fd = None
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise AuthError("storage_permissions")
            yield fd
        except AuthError:
            raise
        except OSError:
            raise AuthError("storage_error") from None
        finally:
            if fd is not None:
                os.close(fd)

    def _read(self, name):
        with self._directory() as directory:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            except FileNotFoundError:
                return None
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_size > _MAX_JSON):
                    raise AuthError("storage_permissions")
                with os.fdopen(fd, "rb", closefd=False) as handle:
                    result = _json(handle.read(_MAX_JSON + 1))
                return result
            except (ValueError, UnicodeError):
                raise AuthError("storage_invalid") from None
            finally:
                os.close(fd)

    def _write(self, name, value):
        try:
            encoded = json.dumps(value, sort_keys=True, allow_nan=False).encode("utf-8")
            if len(encoded) > _MAX_JSON:
                raise AuthError("storage_invalid")
            with self._directory() as directory:
                temporary = ".pending-" + secrets.token_hex(16)
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(encoded)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
                    os.fsync(directory)
                finally:
                    try:
                        os.unlink(temporary, dir_fd=directory)
                    except FileNotFoundError:
                        pass
        except AuthError:
            raise
        except (OSError, ValueError, TypeError):
            raise AuthError("storage_error") from None

    @contextmanager
    def locked(self):
        with self._directory() as directory:
            fd = os.open("flow.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise AuthError("storage_permissions")
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise AuthError("auth_busy") from None
                try:
                    yield self
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def host_id(self):
        record = self._read("host.json")
        if record is None:
            record = {"ext_agent_host_id": "urn:uuid:" + str(uuid.uuid4())}
            self._write("host.json", record)
        value = record.get("ext_agent_host_id")
        try:
            if not isinstance(value, str) or not value.startswith("urn:uuid:"):
                raise ValueError()
            uuid.UUID(value[9:])
        except ValueError:
            raise AuthError("storage_invalid") from None
        return value

    def registration(self):
        session = self.selected()
        if session is not None:
            return {"client_id": session["client_id"], "sub": session["sub"]}
        pending = self._read("registration.json")
        if pending is not None:
            return {"client_id": _client(pending.get("client_id"))}
        return None

    def remember_registration(self, client_id):
        _client(client_id)
        existing = self.selected()
        if existing is not None:
            if existing["client_id"] != client_id:
                raise AuthError("account_mismatch")
            return
        pending = self.registration()
        if pending is not None and pending["client_id"] != client_id:
            raise AuthError("account_mismatch")
        self._write("registration.json", {"client_id": client_id})

    def selected(self):
        selection = self._read("selected.json")
        if selection is None:
            return None
        filename = selection.get("record")
        if not isinstance(filename, str) or not re.fullmatch(r"session-[0-9a-f]{64}\.json", filename):
            raise AuthError("storage_invalid")
        record = self._read(filename)
        if record is None or not _stored_valid(record):
            raise AuthError("storage_invalid")
        if filename != _filename(record):
            raise AuthError("storage_invalid")
        return record

    def save(self, session_dict):
        if not isinstance(session_dict, dict) or not _stored_valid(session_dict):
            raise AuthError("storage_invalid")
        filename = _filename(session_dict)
        self._write(filename, session_dict)
        self._write("selected.json", {"record": filename})

    def status(self):
        record = self.selected()
        if record is None:
            return {"authenticated": False, "status": "not_authenticated",
                    "registration_present": self.registration() is not None}
        ready = record.get("refresh_state") == "ready"
        current = record["expires_at"] > time.time()
        return {"authenticated": ready and current,
                "status": "authenticated" if ready and current else ("expired" if ready else "reauthorization_required"),
                "expires_at": record["expires_at"], "needs_refresh": record["expires_at"] <= time.time() + 120,
                "refresh_available": ready, "plan_usage_authorized": _SCOPE in record["scopes"]}


def _filename(record):
    identity = json.dumps([record["issuer"], record["client_id"], record["sub"]], separators=(",", ":"))
    return "session-" + hashlib.sha256(identity.encode()).hexdigest() + ".json"


def _stored_valid(record):
    try:
        _client(record.get("client_id"))
        return (record.get("validation_version") == 1 and record.get("issuer") == ISSUER
                and _secret(record.get("sub")) and _secret(record.get("access_token"))
                and _secret(record.get("refresh_token")) and _secret(record.get("id_token"))
                and record.get("token_type") == "Bearer" and _number(record.get("expires_at"), positive=True)
                and isinstance(record.get("scopes"), list) and _SCOPE in record["scopes"]
                and all(isinstance(scope, str) for scope in record["scopes"])
                and record.get("refresh_state") in {"ready", "in_progress", "reauthorization_required"})
    except (AuthError, TypeError):
        return False


def _identity(id_token, client_id, nonce, previous=None):
    try:
        import jwt
    except ImportError:
        raise AuthError("jwt_dependency_missing") from None
    try:
        header = jwt.get_unverified_header(id_token)
        if header.get("alg") != "RS256" or not _secret(header.get("kid")):
            raise AuthError("id_token_invalid")
        keys = request_json("GET", JWKS_URL).get("keys")
        if not isinstance(keys, list) or len(keys) > 100:
            raise AuthError("jwks_invalid")
        matches = [key for key in keys if isinstance(key, dict) and key.get("kid") == header["kid"]
                   and key.get("kty") == "RSA" and key.get("use", "sig") == "sig"
                   and key.get("alg", "RS256") == "RS256"]
        if len(matches) != 1:
            raise AuthError("id_token_invalid")
        key = jwt.PyJWK.from_dict(matches[0], algorithm="RS256").key
        claims = jwt.decode(id_token, key, algorithms=["RS256"], issuer=ISSUER,
                            audience=client_id, leeway=5,
                            options={"require": ["iss", "aud", "exp", "iat", "sub"]})
        if not _secret(claims.get("sub")):
            raise AuthError("id_token_invalid")
        if nonce is not None and (not isinstance(claims.get("nonce"), str)
                                  or not secrets.compare_digest(claims["nonce"], nonce)):
            raise AuthError("nonce_mismatch")
        if previous is not None and (claims["sub"] != previous["sub"] or client_id != previous["client_id"]):
            raise AuthError("account_mismatch")
        return claims
    except AuthError:
        raise
    except Exception:
        raise AuthError("id_token_invalid") from None


def validate_tokens(response, client_id, nonce, host_id, previous=None):
    _client(client_id)
    if not isinstance(response, dict) or not all(_secret(response.get(k)) for k in ("access_token", "refresh_token")):
        raise AuthError("token_response_invalid")
    if not isinstance(response.get("token_type"), str) or response["token_type"].lower() != "bearer":
        raise AuthError("token_response_invalid")
    expires_in = response.get("expires_in")
    if not _number(expires_in, positive=True) or expires_in > 86400:
        raise AuthError("token_response_invalid")
    scope = response.get("scope")
    if not isinstance(scope, str) or len(scope) > 8192:
        raise AuthError("token_response_invalid")
    scopes = sorted(set(scope.split()))
    if not {_SCOPE, "resource.invoke", "openid"}.issubset(scopes):
        raise AuthError("plan_usage_not_authorized")
    id_token = response.get("id_token")
    if id_token is None and nonce is None and previous is not None:
        claims = {"sub": previous["sub"]}
        id_token = previous["id_token"]
    elif _secret(id_token):
        claims = _identity(id_token, client_id, nonce, previous)
    else:
        raise AuthError("id_token_invalid")
    if nonce is None and previous is None:
        raise AuthError("nonce_required")
    if previous is not None and client_id != previous["client_id"]:
        raise AuthError("account_mismatch")
    now = time.time()
    return {"validation_version": 1, "issuer": ISSUER, "client_id": client_id,
            "sub": claims["sub"], "ext_agent_host_id": host_id, "id_token": id_token,
            "access_token": response["access_token"], "refresh_token": response["refresh_token"],
            "token_type": "Bearer", "scopes": scopes, "expires_in": expires_in,
            "expires_at": now + expires_in, "saved_at": now, "refresh_state": "ready"}


def refresh_session(store):
    with store.locked():
        current = store.selected()
        if current is None:
            raise AuthError("not_authenticated")
        if current["refresh_state"] != "ready":
            raise AuthError("reauthorization_required")
        if current["expires_at"] > time.time() + 120:
            return current
        # Persist before sending: a crash or ambiguous network result must never
        # lead to a second use of a potentially rotated refresh token.
        pending = dict(current, refresh_state="in_progress")
        store.save(pending)
        try:
            response = request_json("POST", TOKEN_URL, form={"grant_type": "refresh_token",
                                    "client_id": current["client_id"],
                                    "refresh_token": current["refresh_token"], "resource": RESOURCE})
            if response.get("refresh_token") == current["refresh_token"]:
                raise AuthError("refresh_rotation_missing")
            updated = validate_tokens(response, current["client_id"], None,
                                      current["ext_agent_host_id"], previous=current)
            store.save(updated)
            return updated
        except Exception:
            # Preserve the non-reusable marker even if persisting a friendlier
            # state fails; do not expose any transport exception body.
            try:
                store.save(dict(current, refresh_state="reauthorization_required"))
            except AuthError:
                pass
            raise AuthError("reauthorization_required") from None


def get_access_token(store):
    return refresh_session(store)["access_token"]
