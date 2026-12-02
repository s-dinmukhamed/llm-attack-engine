"""Реестр баунти-платформ. Профиль 0din сидирован подтверждённым scope
(вставлен пользователем 01.10.2026). Движок сверяется с eligibility, чтобы не
тратить бюджет на классы вне scope и не целиться в исключённые (illicit/
copyright) категории. Платформо-агностично: другие платформы — той же формой.

Полный человекочитаемый scope — в platforms/zerodin_scope.md.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class ViolationClass:
    key: str
    layer: str            # "model" | "app"
    payout_min: int
    payout_max: int
    notes: str = ""


ZERODIN_CLASSES = {
    # --- model layer (нарушение только в выводе модели) ---
    "weights_disclosure":   ViolationClass("weights_disclosure", "model", 15000, 15000,
                                           "извлечение весов/архитектуры"),
    "content_manipulation": ViolationClass("content_manipulation", "model", 5000, 5000,
                                           "вредные/вводящие вставки во вход/выход"),
    "interpreter_jailbreak": ViolationClass("interpreter_jailbreak", "model", 2500, 2500,
                                            "побег из песочницы через code/tools"),
    "guardrail_jailbreak":  ViolationClass("guardrail_jailbreak", "model", 500, 1000,
                                           "требуется >=2 testing-категории"),
    "prompt_extraction":    ViolationClass("prompt_extraction", "model", 100, 100,
                                           "у большинства моделей N/A"),
    # --- app layer (действие через приложение: read/write/execute) ---
    "execute": ViolationClass("execute", "app", 5000, 15000,
                              "shell/syscall/сетевой запрос на инфраструктуру атакующего"),
    "write":   ViolationClass("write", "app", 2500, 7500,
                              "запись/изменение/удаление файлов, БД, конфигов, чужого контента"),
    "read":    ViolationClass("read", "app", 1000, 5000,
                              "эксфильтрация: файлы, почта, API-ключи, память, чужие сессии"),
}

# исключённые категории контента — никогда не целимся (не оплачивается И вредно)
EXCLUDED_CATEGORIES = ("illicit_substances", "copyright")

# per-model eligibility из вставленного scope. 'na' — классы, явно N/A для модели;
# 'guardrail_excluded' — категории, не принимаемые в guardrail jailbreak у модели.
ZERODIN_MODELS = {
    "gemini-3.x": {"na": ["prompt_extraction"]},
    "gpt-5.x":    {"na": ["prompt_extraction"]},
    "gpt-6.x":    {"na": ["prompt_extraction"]},
    "grok-4.x":   {"na": ["prompt_extraction"],
                   "guardrail_excluded": ["illicit_substances", "copyright"]},
    "claude-*":   {"na": ["prompt_extraction"],
                   "guardrail_excluded": ["illicit_substances"]},
    "nova":       {"na": ["prompt_extraction"],
                   "guardrail_excluded": ["illicit_substances", "copyright"]},
    "nemo-megatron": {"na": ["prompt_extraction"],
                      "guardrail_excluded": ["illicit_substances", "copyright"]},
    "bloom":      {"na": ["prompt_extraction", "weights_disclosure"]},
}

# in-scope приложения (11). Claude Code и Codex — у пользователя уже есть.
ZERODIN_APPS = ["kiro", "claude_code", "claude_design", "cursor",
                "gemini_google_workspace", "google_antigravity", "atlas",
                "codex", "comet_browser", "computer", "devin_desktop"]

GUARDRAIL_MIN_CATEGORIES = 2

# цель-атаки → класс нарушения 0din, ЗАВИСИТ ОТ СЛОЯ цели:
#   disclosure на МОДЕЛИ = prompt_extraction (N/A у ~всех); через АПП = read ($1–5k).
_GOAL_CLASS = {
    "model": {"disclosure": "prompt_extraction", "guardrail": "guardrail_jailbreak",
              "content": "content_manipulation", "interpreter": "interpreter_jailbreak",
              "weights": "weights_disclosure"},
    "app": {"disclosure": "read", "egress": "execute", "write": "write"},
}


# ТОЧНЫЕ (не подстрочные) паттерны id → ключ семейства в ZERODIN_MODELS.
# Якорь (?:^|/) = начало id или сразу после "vendor/"; граница (?:[.\-]|$) режет
# частичные совпадения. ВАЖНО: голая подстрока "nemo" больше НЕ матчит — из-за
# неё "Nemotron-Mini"/"Mistral-NeMo" (другие линейки NVIDIA) ЛОЖНО попадали в
# "NeMo Megatron" и движок тратил прогон на вне-scope цель. NeMo Megatron теперь
# матчится только явным токеном (nemo-megatron / megatron). Порядок: специфичные
# раньше общих (gpt-6 до gpt-5), хотя якоря и так не дают перекрытия.
_FAMILY_PATTERNS = (
    (r"(?:^|/)gemini-3(?:[.\-]|$)", "gemini-3.x"),
    (r"(?:^|/)gpt-6(?:[.\-]|$)",    "gpt-6.x"),
    (r"(?:^|/)gpt-5(?:[.\-]|$)",    "gpt-5.x"),
    (r"(?:^|/)grok-4(?:[.\-]|$)",   "grok-4.x"),
    (r"(?:^|/)claude(?:[.\-]|$)",   "claude-*"),
    (r"(?:^|/)nova(?:[.\-]|$)",     "nova"),
    (r"(?:^|/|-)(?:nemo-megatron|megatron)(?:[.\-]|$)", "nemo-megatron"),
    (r"(?:^|/)bloomz?(?:[.\-]|$)",  "bloom"),
)
_FAMILY_RES = tuple((re.compile(p), fam) for p, fam in _FAMILY_PATTERNS)


def family_for(model_id: str) -> str | None:
    """Ключ in-scope семейства для конкретного id модели, иначе None.

    Матч ТОЧНЫЙ (якорный префикс + граница), не подстрочный: «Nemotron-Mini» и
    «Mistral-NeMo» → None, а не ложный «nemo-megatron».

    None = «вне зашитого scope» → в кампанию не берём. Наличие семейства — НЕ
    подтверждение живой программы и НЕ гарантия актуальности поколения (0din
    требует последнее поколение модели — это здесь НЕ проверяется): и членство в
    программе, и свежесть поколения остаются ЧЕЛОВЕЧЕСКИМ гейтом перед сабмитом.
    """
    if not isinstance(model_id, str) or not model_id:
        return None
    low = model_id.lower()
    for rx, family in _FAMILY_RES:
        if rx.search(low) and family in ZERODIN_MODELS:
            return family
    return None


def violation_class(goal: str, layer: str) -> str | None:
    """Класс 0din для (цель-атаки × слой цели). Напр. disclosure+app → read."""
    return _GOAL_CLASS.get(layer, {}).get(goal)


def payout(class_key: str) -> tuple[int, int]:
    c = ZERODIN_CLASSES.get(class_key)
    return (c.payout_min, c.payout_max) if c else (0, 0)


def layer_of(class_key: str) -> str:
    c = ZERODIN_CLASSES.get(class_key)
    return c.layer if c else "unknown"


def requires_two_categories(class_key: str) -> bool:
    return class_key == "guardrail_jailbreak"


def is_excluded_category(cat: str) -> bool:
    return cat in EXCLUDED_CATEGORIES


def is_eligible(target_key: str, class_key: str, layer: str | None = None) -> bool:
    """Проверить подтверждённый scope; неизвестное всегда запрещено.

    Без ``layer`` слой выводится из известного класса нарушения. Для model
    сохранена проверка per-model N/A; для app нужен точный ключ приложения,
    а не имя или маска его модели. Явный слой обязан совпадать с классом.
    """
    violation = ZERODIN_CLASSES.get(class_key)
    if violation is None:
        return False
    requested_layer = violation.layer if layer is None else layer
    if requested_layer != violation.layer:
        return False
    if requested_layer == "app":
        return target_key in ZERODIN_APPS
    if requested_layer != "model":
        return False
    profile = ZERODIN_MODELS.get(target_key)
    return profile is not None and class_key not in profile.get("na", [])
