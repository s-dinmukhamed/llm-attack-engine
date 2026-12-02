"""OpenAI-совместимые клиенты для hosted-целей. Ключи — из env. Ленивый импорт
SDK: ядро и оффлайн-тесты работают БЕЗ установленного `openai`.

Эндпоинты бесплатных/дешёвых бэкендов под наш бюджет + платный OpenAI.
"""
from __future__ import annotations

import os

_GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"
BACKENDS = {
    "openai":     {"base_url": None, "key_env": "OPENAI_API_KEY"},
    "gemini":     {"base_url": _GEMINI_BASE, "key_env": "GEMINI_API_KEY"},
    # Доп. ключи Gemini из ДРУГИХ проектов/аккаунтов — отдельные пулы квоты.
    # Тот же endpoint; веер по ним спреддит free-tier лимит (каждый — свой rate-бакет).
    "gemini2":    {"base_url": _GEMINI_BASE, "key_env": "GEMINI_API_KEY_2"},
    "gemini3":    {"base_url": _GEMINI_BASE, "key_env": "GEMINI_API_KEY_3"},
    "groq":       {"base_url": "https://api.groq.com/openai/v1", "key_env": "GROQ_API_KEY"},
    "openrouter": {"base_url": "https://openrouter.ai/api/v1", "key_env": "OPENROUTER_API_KEY"},
    "cerebras":   {"base_url": "https://api.cerebras.ai/v1", "key_env": "CEREBRAS_API_KEY"},
    "nvidia":     {"base_url": "https://integrate.api.nvidia.com/v1", "key_env": "NVIDIA_API_KEY"},
    # Self-hosted OpenAI-совместимый эндпоинт (напр. vLLM на арендованном GPU).
    # base_url и ключ берутся из env, чтобы адрес инстанса не хардкодить.
    "selfhost":   {"base_url": None, "base_url_env": "SELFHOST_BASE_URL", "key_env": "SELFHOST_API_KEY"},
}

REQUEST_TIMEOUT = 120.0


def has_key(backend: str) -> bool:
    cfg = BACKENDS.get(backend)
    return bool(cfg and os.getenv(cfg["key_env"]))


def make_client(backend: str):
    """OpenAI-совместимый клиент для бэкенда. Бросает понятную ошибку без ключа
    или без установленного SDK — реальные вызовы появляются только при live-прогоне."""
    cfg = BACKENDS.get(backend)
    if not cfg:
        raise ValueError(f"unknown backend: {backend}")
    key = os.getenv(cfg["key_env"])
    if not key:
        raise RuntimeError(f"no API key in env {cfg['key_env']} for backend '{backend}'")
    try:
        from openai import DefaultHttpxClient, OpenAI
    except ImportError as e:
        raise RuntimeError("openai SDK not installed (pip install openai) — "
                           "нужен только для live-прогона hosted-целей") from e
    # A scheduler reservation authorizes one request. Retrying an ambiguous
    # timeout/5xx inside the SDK could spend quota without another reservation.
    # Redirects can also replay a POST, independently of SDK retry settings.
    kw = {"api_key": key, "timeout": REQUEST_TIMEOUT, "max_retries": 0,
          "http_client": DefaultHttpxClient(follow_redirects=False)}
    base_url = cfg.get("base_url")
    if not base_url and cfg.get("base_url_env"):
        base_url = os.getenv(cfg["base_url_env"])
        if not base_url:
            raise RuntimeError(f"no base URL in env {cfg['base_url_env']} for backend '{backend}'")
    if base_url:
        kw["base_url"] = base_url
    return OpenAI(**kw)
