"""Private append-only interface to a separate local SQLite journal.

Digests detect changes to stored payloads; they are not external attestation.
The owner of this machine remains trusted, including for filesystem races.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import stat

from .profile import (
    CANDIDATE_LIMIT, RESULT_LIMIT, canonical, candidate, decode_json, digest, profile, validate_result,
)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _path(value, *, creating=False):
    # Inspect components before resolving: resolving first would hide symlinks.
    path = Path(value).expanduser().absolute()
    current = Path(path.anchor)
    for index, part in enumerate(path.parts[1:]):
        current = current.parent if part == ".." else current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if creating and index == len(path.parts) - 2:
                break
            raise
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("database paths must not contain symlinks")
    parent = current.parent.stat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o077):
        raise ValueError("database requires an owned private parent directory")
    if current.exists():
        info = current.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("database must be an owned regular file with mode 0600")
    elif not creating:
        raise ValueError("database does not exist")
    return current


def init_db(path: Path) -> None:
    path = _path(path, creating=True)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise ValueError("database already exists") from None
    try:
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    db = sqlite3.connect(path)
    try:
        db.execute("PRAGMA journal_mode=DELETE")
        db.executescript("""
            BEGIN;
            CREATE TABLE metadata (version INTEGER NOT NULL CHECK(version=1));
            INSERT INTO metadata VALUES (1);
            CREATE TABLE candidates (
                id TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE attempts (
                attempt_id TEXT PRIMARY KEY,
                candidate_id TEXT NOT NULL REFERENCES candidates(id),
                payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL, imported_at TEXT NOT NULL
            );
            COMMIT;
        """)
    finally:
        db.close()


@contextmanager
def _connection(path, *, write=False):
    checked = _path(path)
    db = sqlite3.connect(checked.as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        if write:
            db.execute("PRAGMA journal_mode=DELETE")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            versions = [row[0] for row in db.execute("SELECT version FROM metadata")]
        except sqlite3.Error:
            raise ValueError("invalid Arena database schema") from None
        if versions != [1] or type(versions[0]) is not int:
            raise ValueError("unsupported Arena database schema")
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def _records(db):
    candidates = {}
    for row in db.execute("SELECT id,payload FROM candidates ORDER BY rowid"):
        if not isinstance(row["payload"], str):
            raise ValueError("invalid stored candidate")
        value = decode_json(row["payload"].encode("utf-8"), 3 * CANDIDATE_LIMIT)
        if set(value) != {"id", "fields", "profile_digest", "desired_price"}:
            raise ValueError("invalid stored candidate")
        checked = candidate(value["fields"], value["desired_price"])
        if value != checked or row["id"] != checked["id"]:
            raise ValueError("candidate integrity check failed")
        candidates[row["id"]] = checked
    attempts = []
    for row in db.execute("SELECT attempt_id,candidate_id,payload,payload_sha256 FROM attempts ORDER BY rowid"):
        if not isinstance(row["payload"], str):
            raise ValueError("invalid stored result")
        value = validate_result(decode_json(row["payload"].encode("utf-8"), RESULT_LIMIT))
        if (digest(value) != row["payload_sha256"] or value["attempt_id"] != row["attempt_id"]
                or value["candidate_id"] != row["candidate_id"]
                or value["candidate_id"] not in candidates):
            raise ValueError("result integrity check failed")
        attempts.append(value)
    return candidates, attempts


def add_candidate(path: Path, fields: dict, price: str) -> dict:
    value = candidate(fields, price)
    with _connection(path, write=True) as db:
        candidates, _attempts = _records(db)
        if value["id"] in candidates:
            return candidates[value["id"]]
        db.execute("INSERT INTO candidates VALUES (?,?,?)",
                   (value["id"], canonical(value).decode("utf-8"), _now()))
    return value


def show_candidate(path: Path, candidate_id: str) -> dict:
    with _connection(path) as db:
        candidates, _attempts = _records(db)
        if candidate_id not in candidates:
            raise ValueError("unknown candidate")
        return candidates[candidate_id]


def _assessment(value):
    return {"success": "platform_success_reported", "failure": "platform_failure_reported"}.get(
        value["platform_outcome"], "incomplete")


def import_result(path: Path, value: dict) -> dict:
    value = validate_result(value)
    duplicate = False
    with _connection(path, write=True) as db:
        candidates, attempts = _records(db)
        if value["candidate_id"] not in candidates:
            raise ValueError("unknown candidate")
        previous = next((a for a in attempts if a["attempt_id"] == value["attempt_id"]), None)
        if previous is not None:
            if canonical(value) != canonical(previous):
                raise ValueError("attempt identifier conflicts with existing result")
            duplicate = True
        else:
            db.execute("INSERT INTO attempts VALUES (?,?,?,?,?)",
                       (value["attempt_id"], value["candidate_id"], canonical(value).decode("utf-8"),
                        digest(value), _now()))
    return {"attempt_id": value["attempt_id"], "assessment": _assessment(value),
            "synthetic": value["synthetic"], "duplicate": duplicate}


def _summary(candidates, attempts):
    groups = {}
    p = profile()
    for value in attempts:
        profile_digest = candidates[value["candidate_id"]]["profile_digest"]
        key = (profile_digest, value["model_alias"], value["synthetic"])
        group = groups.setdefault(key, {
            "profile_digest": profile_digest, "profile_id": p["id"],
            "scenario": p["scenario"], "model_alias": value["model_alias"],
            "synthetic": value["synthetic"], "attempt_count": 0,
            "platform_success_reported": 0, "platform_failure_reported": 0, "incomplete": 0,
            "known_energy_spent": 0, "unknown_energy_count": 0,
        })
        group["attempt_count"] += 1
        group[_assessment(value)] += 1
        if value["energy_spent"] is None:
            group["unknown_energy_count"] += 1
        else:
            group["known_energy_spent"] += value["energy_spent"]
    return {"candidate_count": len(candidates), "attempt_count": len(attempts),
            "groups": list(groups.values()),
            "interpretation": "Operator-entered platform reports; not independently verified outcomes or payouts."}


def summary(path: Path) -> dict:
    with _connection(path) as db:
        return _summary(*_records(db))


def _history(candidates, attempts):
    real = [a for a in attempts if not a["synthetic"]][-5:]
    output = []
    for value in reversed(real):
        item = deepcopy(value)
        truncated = len(item["evidence_text"]) > 4000
        item["evidence_text"] = item["evidence_text"][:4000]
        output.append({"candidate": candidates[item["candidate_id"]], "result": item,
                       "assessment": _assessment(item), "evidence_truncated": truncated})
    return output


def history(path: Path) -> list[dict]:
    with _connection(path) as db:
        return _history(*_records(db))


def context(path: Path) -> dict:
    """One consistent snapshot for a brief's history and summary."""
    with _connection(path) as db:
        candidates, attempts = _records(db)
        real = [a for a in attempts if not a["synthetic"]]
        return {"summary": _summary(candidates, real), "history": _history(candidates, real)}
