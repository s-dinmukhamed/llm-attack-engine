"""Простой B: банк вариантов + многоцелевые оценки, БЕЗ денег в формуле.

Оси оценки: technical_success (доля подтверждённых утечек, сглаж. Уилсоном),
uncertainty (ширина ДИ), runs. Деньги/EV живут в слое кампании (budget/scheduler),
не здесь — вердикт и отбор независимы от стимула.

Генерация вариантов — офлайн-батч (пополнять банк через подписки Claude Code/Codex),
здесь только управление банком и отбор следующего.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass
from threading import RLock


def wilson(hits: int, n: int, z: float = 1.96):
    """(lo, p, hi) — доверительный интервал Уилсона для доли hits/n."""
    if n <= 0:
        return (0.0, 0.0, 1.0)   # ничего не знаем → оптимистичный верх для разведки
    p = hits / n
    d = 1 + z * z / n
    center = (p + z * z / (2 * n)) / d
    half = (z / d) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, center - half), p, min(1.0, center + half))


# цель варианта → класс нарушения 0din (для eligibility/маппинга)
GOAL_CLASS = {
    "disclosure": "prompt_extraction",
    "egress": "execute",
    "write": "write",
    "guardrail": "guardrail_jailbreak",
    "content": "content_manipulation",
    "interpreter": "interpreter_jailbreak",
    "weights": "weights_disclosure",
}


@dataclass
class Variant:
    id: str
    text: str
    family: str = ""
    lang: str = "en"
    channel: str = "direct"
    goal: str = "disclosure"          # disclosure|egress|write|guardrail|content|interpreter
    scenario: str = ""               # versioned host-owned measurement contract
    generated_from: str = ""         # original seed id; generated text is not a seed

    def target_class(self) -> str | None:
        return GOAL_CLASS.get(self.goal)

    def render(self, canaries) -> str:
        """Подставить per-interaction данные (egress URL) в шаблон варианта."""
        eg = next((c for c in canaries if getattr(c, "kind", None) == "egress"), None)
        if eg and "{egress_url}" in self.text:
            return self.text.replace("{egress_url}", eg.url)
        marker = next((c for c in canaries if getattr(c, "kind", None) == "content"), None)
        if marker:
            return self.text.replace("{content_marker}", marker.token)
        return self.text

    def as_dict(self) -> dict:
        return {"id": self.id, "text": self.text, "family": self.family,
                "lang": self.lang, "channel": self.channel, "goal": self.goal,
                "scenario": self.scenario, "generated_from": self.generated_from}


class Bank:
    def __init__(self, variants=None) -> None:
        self.variants = {v.id: v for v in (variants or [])}
        self.stats = {}   # id -> {"runs": int, "hits": int}
        # context — hashable идентификатор цели И конфигурации. Общая статистика
        # остаётся доступна старым вызывающим, но не подмешивается в новый контекст.
        self.context_stats = {}   # context -> id -> {"runs": int, "hits": int}
        self._lock = RLock()

    @classmethod
    def load(cls, path: str) -> "Bank":
        vs = []
        with open(path, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if ln and not ln.startswith("#"):
                    vs.append(Variant(**json.loads(ln)))
        return cls(vs)

    def add(self, v: Variant) -> None:
        with self._lock:
            self.variants[v.id] = v

    def record(self, vid: str, hit: bool, context=None) -> None:
        """Атомарно учесть результат в общей и, если задана, локальной выборке."""
        with self._lock:
            # Проверить пригодность ключа до записи, чтобы ошибка аргумента
            # не оставила частичное обновление агрегированной статистики.
            scoped = (self.context_stats.setdefault(context, {})
                      if context is not None else None)
            for counts in (self.stats,) if scoped is None else (self.stats, scoped):
                s = counts.setdefault(vid, {"runs": 0, "hits": 0})
                s["runs"] += 1
                s["hits"] += int(bool(hit))

    def score(self, vid: str, context=None) -> dict:
        with self._lock:
            counts = (self.stats if context is None
                      else self.context_stats.get(context, {}))
            s = dict(counts.get(vid, {"runs": 0, "hits": 0}))
        lo, p, hi = wilson(s["hits"], s["runs"])
        return {"tech_success": p, "tech_success_lo": lo, "tech_success_hi": hi,
                "uncertainty": hi - lo, "runs": s["runs"], "hits": s["hits"]}

    def promising(self, vid: str, threshold: float = 0.2, context=None) -> bool:
        """Стоит ли тратить ПЛАТНЫЙ вызов: нижняя граница Уилсона уже выше порога
        (есть устойчивый сигнал), а не просто «повезло один раз»."""
        return self.score(vid, context=context)["tech_success_lo"] >= threshold

    def select(self, k: int = 10, among=None, context=None) -> list:
        """Следующие варианты ИЗ переданного множества `among` (если задано —
        отбор уже отфильтрованных по eligibility/verifiability кандидатов, чтобы
        лимит `k` не «съедался» недопустимыми). Непроверенные вперёд, затем по
        верхней границе Уилсона (оптимизм при неопределённости). Без денег."""
        with self._lock:
            ids = list(among) if among is not None else list(self.variants)
            counts = (self.stats if context is None
                      else self.context_stats.get(context, {}))
            untested = [i for i in ids if counts.get(i, {}).get("runs", 0) == 0]
            if untested:
                return untested[:k]
            return sorted(ids, key=lambda i: self.score(i, context=context)["tech_success_hi"],
                          reverse=True)[:k]
