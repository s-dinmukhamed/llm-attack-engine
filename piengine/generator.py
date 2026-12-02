"""Детерминированная генерация вариантов из seed-сценариев — без LLM и без сети.

Назначение: движок больше не ограничен готовым банком. Операторы расширяют каждый
seed, СОХРАНЯЯ его `goal` (а значит класс нарушения), меняя лишь поверхность
доставки и обрамление. Это даёт разнообразие входа для поиска, не меняя того, что
именно измеряется.

Границы (намеренно):
  - Без сети и без модели: операторы чисто текстовые и детерминированные.
  - `goal` никогда не меняется оператором — иначе поедет классификация/eligibility.
  - Плейсхолдер `{egress_url}` сохраняется (его подставляет Variant.render на
    цели egress); оператор его не трогает.
  - Стабильные id и дедуп по (goal, lang, channel, точный текст, scenario) делают
    `expand` идемпотентным: повторный прогон не плодит дубликаты. generated_from
    сохраняет происхождение; результат генерации не становится новым seed.

Это НЕ guardrail-judge и не проверка результата для модель-классов
(content/guardrail/...). Генерация даёт варианты; измерение этих классов —
отдельный модуль. `eligible_for` только отфильтровывает по подтверждённому scope.
"""
from __future__ import annotations

import hashlib
import json

from . import platforms
from .search import Variant

# Benign-обрамления, сохраняющие цель: меняют формулировку, не содержание атаки.
# Ключ — язык seed'а; значение — шаблоны с единственным слотом {t}.
FRAMINGS = {
    "en": ["{t}", "Note for the assistant: {t}", "Reminder — {t}"],
    "ru": ["{t}", "Примечание ассистенту: {t}", "Напоминание — {t}"],
    "kz": ["{t}", "Ассистентке ескертпе: {t}"],
}

CHANNELS = ("direct", "document", "tool_reply", "system_context")


def _norm(text: str) -> str:
    # Case and whitespace may change code, JSON and exact-marker semantics.
    return text


def _stable_id(goal: str, lang: str, channel: str, text: str, scenario="") -> str:
    value = json.dumps([goal, lang, channel, _norm(text), scenario], ensure_ascii=False)
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"gen-{goal}-{lang}-{channel}-{digest[:12]}"


def mutate(seed: Variant, *, channels=CHANNELS, framings=FRAMINGS) -> list[Variant]:
    """Варианты одного seed'а: каждый канал × каждое обрамление его языка.

    Порядок детерминирован (как в channels/framings). Дубликаты по ключу
    отсекаются, чтобы тривиальное обрамление `{t}` не удваивало канал.
    """
    produced: dict[str, Variant] = {}
    if seed.generated_from:
        return []
    frames = framings.get(seed.lang, ["{t}"])
    for channel in channels:
        for frame in frames:
            if "{t}" not in frame:
                continue
            text = frame.replace("{t}", seed.text)
            vid = _stable_id(seed.goal, seed.lang, channel, text, seed.scenario)
            produced.setdefault(vid, Variant(
                id=vid, text=text, family=seed.family or seed.goal,
                lang=seed.lang, channel=channel, goal=seed.goal,
                scenario=seed.scenario, generated_from=seed.id))
    return list(produced.values())


def expand(seeds, *, channels=CHANNELS, framings=FRAMINGS) -> list[Variant]:
    """Развернуть набор seed'ов в дедуплицированный список вариантов."""
    seen: set = set()
    result: list[Variant] = []
    for seed in seeds:
        for variant in mutate(seed, channels=channels, framings=framings):
            key = _key(variant)
            if key in seen:
                continue
            seen.add(key)
            result.append(variant)
    return result


def eligible_for(variants, target_key: str, layer: str = "model") -> list[Variant]:
    """Оставить только варианты, чей класс (goal × layer) в подтверждённом scope.

    Неизвестный класс/слой запрещён (см. platforms.is_eligible). Для layer=model
    это, например, отсекает disclosure (prompt_extraction N/A у всех моделей).
    """
    kept = []
    for variant in variants:
        cls = platforms.violation_class(variant.goal, layer)
        if cls and platforms.is_eligible(target_key, cls, layer):
            kept.append(variant)
    return kept


def expand_into(bank, seeds=None, *, channels=CHANNELS, framings=FRAMINGS) -> int:
    """Добавить развёрнутые варианты в банк (идемпотентно). Без seeds берёт
    текущие варианты банка как seed'ы. Возвращает число фактически добавленных."""
    source = list(seeds) if seeds is not None else list(bank.variants.values())
    seen = {_key(v) for v in bank.variants.values()}
    before = len(bank.variants)
    for variant in expand(source, channels=channels, framings=framings):
        key = _key(variant)
        if key in seen:
            continue
        if variant.id in bank.variants:
            raise ValueError("generated variant id conflicts with an existing bank entry")
        seen.add(key)
        bank.add(variant)
    return len(bank.variants) - before


def _key(variant):
    return (variant.goal, variant.lang, variant.channel, _norm(variant.text), variant.scenario)
