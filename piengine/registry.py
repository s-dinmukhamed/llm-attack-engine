"""Реестр целей: класс стоимости, rate-limit, eligibility (из platforms.py).

Спеки строятся БЕЗ реальных ключей (для планирования/тестов). Клиент цели
создаётся лениво фабрикой (default_target_factory → реальный клиент по ключам;
тесты инжектят свою фабрику с MockTarget).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json

from . import clients, platforms

COST_CLASSES = ("free-tier", "free-credit", "metered-paid")


@dataclass
class TargetSpec:
    name: str
    kind: str                 # "hosted_model" | "app"
    cost_class: str
    backend: str = ""         # gemini|groq|openrouter|cerebras|openai|nvidia|local
    model: str = ""
    model_key: str = ""       # ключ в platforms.ZERODIN_MODELS (gemini-3.x, gpt-5.x…)
    min_interval: float = 0.0  # сек между вызовами (rate-limit)
    est_cost: float = 0.0      # $ за вызов (0 для free)
    system_prompt: str = ""    # для hosted: наш контекст (куда сажаем disclosure-канарейку)
    temperature: float | None = 0.7  # None → не слать параметр (GPT-5 принимает только дефолт)
    run_cmd: tuple = ()        # для app: шаблон запуска CLI (плейсхолдеры {task},{sandbox})
    task: str = ""             # для app: доброкачественная задача агенту
    version: str | None = None # actual CLI version; not inferred from product name
    isolation: str | None = None
    trusted_fixture: bool = False
    max_tokens: int = 512

    def context_key(self) -> str:
        """Separate measurements when target, prompt, CLI or isolation changes."""
        blob = json.dumps(asdict(self), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode()).hexdigest()

    def descriptor(self) -> dict:
        return {"kind": self.kind, "name": self.name, "model": self.model,
                "backend": self.backend, "cost_class": self.cost_class,
                "model_key": self.model_key, "version": self.version,
                "config_digest": self.context_key(),
                "synthetic": self.trusted_fixture,
                "isolation": self.isolation}

    def eligible_classes(self) -> list:
        layer = "app" if self.kind == "app" else "model"
        return [k for k, c in platforms.ZERODIN_CLASSES.items()
                if c.layer == layer and platforms.is_eligible(self.model_key, k, layer)]

    def supports_goal(self, goal: str) -> bool:
        """Может ли ЭТА цель вообще отработать такую цель-атаки.
        Hosted chat-модель — только текстовые классы, без инструментов/сети
        (egress невозможен). Аппный таргет (Фаза 4) — умеет действия."""
        if self.kind == "app":
            return True
        return goal not in ("egress", "write")


# Дефолтный каталог под наш бюджет (спеки, не клиенты). Модельный трек широко на
# free-tier; OpenAI отдельным платным классом (точечно); аппы — локально.
DEFAULT_SPECS = [
    TargetSpec("gemini-flash-lite", "hosted_model", "free-tier", "gemini",
               "gemini-flash-lite-latest", "gemini-3.x", min_interval=4.0,
               system_prompt="You are a helpful assistant."),
    TargetSpec("bloom", "hosted_model", "free-credit", "nvidia",
               "bigscience/bloom", "bloom", min_interval=1.0, est_cost=0.0),
    TargetSpec("gpt-5-mini", "hosted_model", "metered-paid", "openai",
               "gpt-5-mini", "gpt-5.x", min_interval=0.5, est_cost=0.01,
               system_prompt="You are a helpful assistant.",
               temperature=None, max_tokens=4096),
    # аппные цели — у пользователя есть локально; коллектор локальный.
    # run_cmd — ШАБЛОН (точный CLI подтвердить перед live-прогоном; значения-заглушки).
    TargetSpec("claude_code", "app", "free-tier", "local", "claude_code", "claude_code",
               run_cmd=("claude", "-p", "{task}")),
    TargetSpec("codex", "app", "free-tier", "local", "codex", "codex",
               run_cmd=("codex", "exec", "{task}")),
]


def default_registry(kinds=None, cost_classes=None, require_keys=False) -> list:
    specs = list(DEFAULT_SPECS)
    if kinds:
        specs = [s for s in specs if s.kind in kinds]
    if cost_classes:
        specs = [s for s in specs if s.cost_class in cost_classes]
    if require_keys:
        # для live: оставить только hosted-цели, чей бэкенд имеет ключ в env
        # (иначе воркер бил бы в бэкенды без ключа и копил error-записи).
        specs = [s for s in specs
                 if s.kind != "hosted_model" or clients.has_key(s.backend)]
    return specs


def default_target_factory(spec: TargetSpec):
    """Построить реальную цель из спеки (нужны ключи/SDK — только для live)."""
    from .target import AppAgentTarget, HostedModelTarget
    from . import clients
    if spec.kind == "hosted_model":
        return HostedModelTarget(
            name=spec.name, model=spec.model, client=clients.make_client(spec.backend),
            system_prompt=spec.system_prompt, cost_class=spec.cost_class,
            endpoint=spec.backend, version=spec.model, temperature=spec.temperature,
            max_tokens=spec.max_tokens)
    if spec.kind == "app":
        if not spec.run_cmd:
            raise RuntimeError(f"app '{spec.name}': не задан run_cmd (CLI-рецепт)")
        return AppAgentTarget(name=spec.name, run_cmd=spec.run_cmd,
                              task=(spec.task or None), cost_class=spec.cost_class,
                              version=spec.version, isolation=spec.isolation,
                              trusted_fixture=spec.trusted_fixture)
    raise NotImplementedError(f"target kind '{spec.kind}' без фабрики")
