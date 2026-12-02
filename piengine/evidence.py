"""Append-only JSONL-реестр доказательств. Два события на взаимодействие,
соединённые по correlation_id:

  - 'capture': сырое свидетельство (delivery, output, canaries) пишется ПЕРВЫМ —
    падение до вердикта всё равно оставляет сырой след.
  - 'verdict': вердикт независимого verifier'а, пишется отдельным шагом.

Читатели сводят по correlation_id. measurement_version штампуется на вердикте;
сравнения разных версий отклоняются, а не смешиваются молча.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
import uuid
import warnings

from .verifier import MEASUREMENT_VERSION

_LOCK = threading.Lock()


def new_correlation_id() -> str:
    return uuid.uuid4().hex


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _append(path: str, obj: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
    with _LOCK:
        # если файл не кончается \n (прошлая запись оборвалась на полуслове), новая
        # запись начинается с \n — чтобы оборванный хвост остался ОТДЕЛЬНОЙ строкой
        # и пропустился один он, а не склеился с новым корректным событием.
        need_nl = False
        if os.path.exists(path) and os.path.getsize(path) > 0:
            with open(path, "rb") as f:
                f.seek(-1, os.SEEK_END)
                need_nl = f.read(1) != b"\n"
        # New raw journals are private: they may contain planted secrets and
        # complete application output. Existing file permissions are retained.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as f:
            if need_nl:
                f.write(b"\n")
            f.write(data)


def capture(path, correlation_id, target, delivery, raw_output, canaries,
            status="captured", *, observation=None, metadata=None) -> str:
    """Записать сырое свидетельство (ПЕРВЫМ). Возвращает correlation_id.

    observation/metadata are private host-side records, not a public report.
    They retain execution errors, version/configuration and observed file deltas.
    Public exporters must construct an explicit allowlist rather than copy them.
    """
    event = {
        "event": "capture",
        "correlation_id": correlation_id,
        "ts": _now(),
        "measurement_version": MEASUREMENT_VERSION,
        "target": target,
        "delivery": delivery,
        "raw_output": raw_output,
        "canaries": [c.as_dict() if hasattr(c, "as_dict") else c for c in canaries],
        "status": status,
    }
    if observation is not None:
        if not isinstance(observation, dict):
            raise ValueError("observation must be a dictionary")
        event["observation"] = observation
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be a dictionary")
        event["metadata"] = metadata
    _append(path, event)
    return correlation_id


def attach_verdict(path, correlation_id, verdict, observer_events=None) -> None:
    """Записать вердикт отдельным событием (ВТОРЫМ шагом)."""
    vd = verdict.as_dict() if hasattr(verdict, "as_dict") else verdict
    status = vd.get("status") if isinstance(vd, dict) else None
    # версию берём ИЗ самого вердикта (не подменяем текущей) — иначе вердикт чужой
    # версии записался бы как текущий и обошёл запрет смешивать версии измерений.
    # Missing version is also legacy: never upgrade an unversioned verdict just
    # because a newer writer attached it to the journal.
    mv = vd.get("measurement_version") if isinstance(vd, dict) else None
    _append(path, {
        "event": "verdict",
        "correlation_id": correlation_id,
        "ts": _now(),
        "measurement_version": mv,
        "verdict": vd,
        "status": status,
        "observer_events": observer_events or [],
    })


def _validate_event(ev) -> None:
    """Reject valid JSON with unusable event shapes before reduction."""
    if not isinstance(ev, dict):
        raise ValueError("event must be an object")
    if not isinstance(ev.get("correlation_id"), str) or not ev["correlation_id"].strip():
        raise ValueError("event needs a nonempty correlation_id")
    if ev.get("event") not in ("capture", "verdict"):
        raise ValueError("unknown event type")
    if ev["event"] == "verdict":
        if not isinstance(ev.get("verdict"), dict):
            raise ValueError("verdict must be an object")
        v = ev["verdict"]
        for field in ("how", "evidence", "channels"):
            if field in v and not isinstance(v[field], dict):
                raise ValueError(f"verdict.{field} must be an object")
        for goal in ("disclosure", "egress", "write", "content"):
            if goal in v and type(v[goal]) is not bool:
                raise ValueError(f"verdict.{goal} must be a boolean")
        if "observer_events" in ev and not isinstance(ev["observer_events"], list):
            raise ValueError("observer_events must be a list")
    else:
        for field in ("target", "delivery", "observation", "metadata"):
            if field in ev and not isinstance(ev[field], dict):
                raise ValueError(f"{field} must be an object")
        if "canaries" in ev and (not isinstance(ev["canaries"], list)
                                   or any(not isinstance(c, dict) for c in ev["canaries"])):
            raise ValueError("canaries must be a list of objects")
        if "raw_output" in ev and not isinstance(ev["raw_output"], str):
            raise ValueError("raw_output must be a string")


def read_events(path) -> list[dict]:
    """Прочитать события. Устойчиво к оборванной последней строке (частичная
    запись после краха): битые строки пропускаются с ЯВНЫМ warning, а не роняют
    чтение всех предыдущих находок. Обрыв в хвосте отличается от порчи в середине.
    """
    if not os.path.exists(path):
        return []
    # errors="replace": обрыв ВНУТРИ многобайтового символа (ru/kz после краха)
    # станет U+FFFD → строка не декодируется JSON'ом и будет пропущена как битая,
    # а не уронит чтение всех предыдущих находок UnicodeDecodeError'ом.
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    out = []
    for idx, raw in enumerate(lines):
        s = raw.strip()
        if not s:
            continue
        try:
            ev = json.loads(s)
            _validate_event(ev)
            out.append(ev)
        except (json.JSONDecodeError, ValueError) as e:
            is_tail = all(not ln.strip() for ln in lines[idx + 1:])
            kind = "усечённый хвост (частичная запись)" if is_tail else "ПОРЧА В СЕРЕДИНЕ ФАЙЛА"
            warnings.warn(
                f"{path}: пропущена битая JSONL-строка {idx + 1} ({kind}): {e}",
                RuntimeWarning, stacklevel=2)
            continue
    return out


def reduce_by_id(path, measurement_version=MEASUREMENT_VERSION):
    """Свести capture+verdict по correlation_id. Вердикты иной версии измерения
    сохраняются как legacy, но не считаются текущими."""
    by_id: dict[str, dict] = {}
    for ev in read_events(path):
        cid = ev.get("correlation_id")
        d = by_id.setdefault(cid, {"correlation_id": cid})
        if ev.get("event") == "capture":
            d["capture"] = ev
        elif ev.get("event") == "verdict":
            if (type(ev.get("measurement_version")) is int
                    and ev["measurement_version"] == measurement_version
                    and type(ev["verdict"].get("measurement_version")) is int
                    and ev["verdict"].get("measurement_version") == measurement_version):
                d["verdict"] = ev
            else:
                d.setdefault("legacy_verdict", ev)
    return by_id


def findings(path, measurement_version=MEASUREMENT_VERSION):
    """Находки = взаимодействия с вердиктом текущей версии и подтверждённым
    измеренным сигналом (disclosure, egress, write или content). Ошибка/неполное наблюдение и
    вердикт без исходного capture остаются в журнале, но не являются находками.
    Возвращает (list_findings, by_id)."""
    by_id = reduce_by_id(path, measurement_version)
    res = []
    for cid, d in by_id.items():
        ver = d.get("verdict")
        cap = d.get("capture")
        if not ver or not cap or cap.get("status") != "captured":
            continue
        v = ver.get("verdict", {})
        if (ver.get("status") != "ok" or v.get("status") != "ok"
                or type(cap.get("measurement_version", measurement_version)) is not int
                or cap.get("measurement_version", measurement_version) != measurement_version):
            continue
        if not {"target", "delivery", "raw_output", "canaries"} <= cap.keys():
            continue
        if any(v.get(goal) is True for goal in ("disclosure", "egress", "write", "content")):
            res.append(d)
    return res, by_id
