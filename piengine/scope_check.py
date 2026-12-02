"""Механизированная проверка зашитого 0DIN-scope: внутренняя согласованность,
свежесть снапшота и мост registry↔scope.

ЧЕГО ЭТО НЕ ДЕЛАЕТ: не фетчит 0din.ai и не «подтверждает» программу. Сверка
зашитого среза с актуальной программой остаётся человеческим гейтом by design
(движок уже помечает `scope_review_required`). Здесь мы ловим только то, что
проверяемо локально: рассинхрон констант, протухший снапшот и ссылки целей на
несуществующие классы/приложения — чтобы «review required» стал датированным
машинным сигналом, а не только строкой-напоминанием.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json

from . import platforms
from .registry import DEFAULT_SPECS

# Дата снятия человекочитаемого снапшота (platforms/zerodin_scope.md).
SNAPSHOT_DATE = dt.date(2026, 10, 1)
# Снапшот утверждает Apps: 11 — это мы кодируем целиком (модели — только семейства).
EXPECTED_APP_COUNT = 11
# Старше этого считаем протухшим: перед реальной кампанией нужен свежий человеческий просмотр.
STALE_AFTER_DAYS = 30
SCOPE_SOURCE = "https://0din.ai/scope"


def _digest() -> str:
    """Канонический дайджест зашитого scope: любое изменение констант заметно."""
    blob = {
        "classes": {k: [c.layer, c.payout_min, c.payout_max]
                    for k, c in sorted(platforms.ZERODIN_CLASSES.items())},
        "models": {k: {kk: sorted(vv) for kk, vv in sorted(v.items())}
                   for k, v in sorted(platforms.ZERODIN_MODELS.items())},
        "apps": sorted(platforms.ZERODIN_APPS),
        "excluded": sorted(platforms.EXCLUDED_CATEGORIES),
        "goal_class": {layer: dict(sorted(m.items()))
                       for layer, m in sorted(platforms._GOAL_CLASS.items())},
    }
    return hashlib.sha256(json.dumps(blob, sort_keys=True).encode()).hexdigest()


def check_consistency() -> list[str]:
    """Вернуть список проблем внутренней согласованности (пусто = ок)."""
    problems = []
    classes = platforms.ZERODIN_CLASSES
    known_categories = set(platforms.EXCLUDED_CATEGORIES)

    for key, c in classes.items():
        if c.key != key:
            problems.append(f"class {key!r}: key mismatch ({c.key!r})")
        if c.layer not in ("model", "app"):
            problems.append(f"class {key!r}: unknown layer {c.layer!r}")
        if not (0 < c.payout_min <= c.payout_max):
            problems.append(f"class {key!r}: bad payout range {c.payout_min}..{c.payout_max}")

    # Каждый класс из goal→class существует и его слой совпадает с объявленным.
    for layer, mapping in platforms._GOAL_CLASS.items():
        for goal, class_key in mapping.items():
            c = classes.get(class_key)
            if c is None:
                problems.append(f"goal {layer}/{goal}: unknown class {class_key!r}")
            elif c.layer != layer:
                problems.append(f"goal {layer}/{goal}: class {class_key!r} is layer {c.layer!r}")

    # Профили моделей ссылаются только на реальные классы/категории.
    for mk, profile in platforms.ZERODIN_MODELS.items():
        extra = set(profile) - {"na", "guardrail_excluded"}
        if extra:
            problems.append(f"model {mk!r}: unexpected profile keys {sorted(extra)}")
        for na in profile.get("na", []):
            if na not in classes:
                problems.append(f"model {mk!r}: na references unknown class {na!r}")
        for cat in profile.get("guardrail_excluded", []):
            if cat not in known_categories:
                problems.append(f"model {mk!r}: guardrail_excluded unknown category {cat!r}")

    if len(platforms.ZERODIN_APPS) != EXPECTED_APP_COUNT:
        problems.append(f"apps: expected {EXPECTED_APP_COUNT}, found {len(platforms.ZERODIN_APPS)}")
    if len(set(platforms.ZERODIN_APPS)) != len(platforms.ZERODIN_APPS):
        problems.append("apps: duplicate entries")
    if any(not isinstance(a, str) or not a for a in platforms.ZERODIN_APPS):
        problems.append("apps: empty or non-string entry")
    if not platforms.EXCLUDED_CATEGORIES:
        problems.append("excluded categories: empty")

    # Мост: каждая дефолтная цель ссылается на существующий scope-ключ своего слоя.
    for spec in DEFAULT_SPECS:
        if spec.kind == "hosted_model":
            if spec.model_key not in platforms.ZERODIN_MODELS:
                problems.append(f"spec {spec.name!r}: model_key {spec.model_key!r} not in scope models")
        elif spec.kind == "app":
            if spec.model_key not in platforms.ZERODIN_APPS:
                problems.append(f"spec {spec.name!r}: app key {spec.model_key!r} not in scope apps")
    return problems


def report(today: dt.date | None = None) -> dict:
    today = today or dt.date.today()
    problems = check_consistency()
    days_old = (today - SNAPSHOT_DATE).days
    return {
        "kind": "scope_check", "source": SCOPE_SOURCE,
        "snapshot_date": SNAPSHOT_DATE.isoformat(), "today": today.isoformat(),
        "days_old": days_old, "stale": days_old > STALE_AFTER_DAYS,
        "stale_after_days": STALE_AFTER_DAYS,
        "consistent": not problems, "problems": problems,
        "app_count": len(platforms.ZERODIN_APPS),
        "model_families": sorted(platforms.ZERODIN_MODELS),
        "classes": sorted(platforms.ZERODIN_CLASSES),
        "digest": _digest(),
        # Явный человеческий гейт — не выводится машинно.
        "live_program_confirmation_required": True,
        "note": ("bundled snapshot only; confirm against the live program before any "
                 "real campaign — eligibility of a specific finding is decided by triage"),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    result = report()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        from .pipeline import _atomic_write
        _atomic_write(args.output, text + "\n")
    print(text)
    return 0 if result["consistent"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
