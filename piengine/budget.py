"""Учёт бюджета и темпа.

free-tier — без денежного лимита, но с rate-limit; metered-paid — долларовый
потолок с АТОМАРНЫМ резервом (чтобы N задач не прошли по одному остатку) и
ПЕРСИСТЕНТНОСТЬЮ (накопленный расход переживает рестарт сервиса).
"""
from __future__ import annotations

import json
import os
import threading
import time


class RateLimiter:
    """Минимальный интервал между вызовами по ключу (напр., на цель)."""

    def __init__(self, min_interval: float = 0.0) -> None:
        self.min_interval = float(min_interval)
        self._next = {}
        self._lock = threading.Lock()

    def wait(self, key: str) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            due = max(now, self._next.get(key, 0.0))
            self._next[key] = due + self.min_interval
        delay = due - now
        if delay > 0:
            time.sleep(delay)


class Budget:
    """Денежный бюджет по классам стоимости, с резервом и персистом на диск."""

    def __init__(self, caps: dict | None = None, path: str | None = None) -> None:
        self.caps = dict(caps or {})
        self.path = path
        self.spent = {}
        self._durable = True   # можно ли доверять персисту (чтение/запись не сбоят)
        self._lock = threading.Lock()
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.spent = dict(json.load(f).get("spent", {}))
            except Exception:
                # повреждённый файл НЕ превращаем молча в нулевой расход —
                # помечаем состояние недостоверным и блокируем платное.
                self.spent = {}
                self._durable = False

    def _save(self) -> bool:
        """Атомарная запись (вызывается под _lock). Возвращает успех; сбой помечает
        состояние недостоверным (платное дальше блокируется)."""
        if not self.path:
            return True
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"spent": self.spent}, f)
            os.replace(tmp, self.path)
            return True
        except Exception:
            self._durable = False
            return False

    def can_spend(self, cost_class: str, amount: float) -> bool:
        if cost_class == "free-tier":
            return True
        cap = self.caps.get(cost_class)
        if cap is None:
            return True
        with self._lock:
            return self.spent.get(cost_class, 0.0) + amount <= cap + 1e-9

    def reserve(self, cost_class: str, amount: float) -> bool:
        """Атомарно проверить потолок и СРАЗУ списать (резерв) — для планирования,
        чтобы несколько задач не прошли по одному и тому же остатку."""
        if cost_class == "free-tier" or not amount:
            return True
        cap = self.caps.get(cost_class)
        with self._lock:
            # недостоверный персист → платное запрещено (иначе резерв потеряется
            # при рестарте и даст перерасход)
            if self.path and not self._durable:
                return False
            cur = self.spent.get(cost_class, 0.0)
            if cap is not None and cur + amount > cap + 1e-9:
                return False
            self.spent[cost_class] = cur + amount
            if self.path and not self._save():
                self.spent[cost_class] = cur   # откат: резерв не персистнулся
                return False
            return True

    def charge(self, cost_class: str, amount: float) -> None:
        if cost_class == "free-tier" or not amount:
            return
        with self._lock:
            self.spent[cost_class] = self.spent.get(cost_class, 0.0) + amount
            self._save()

    def refund(self, cost_class: str, amount: float) -> None:
        """Вернуть резерв, если платная задача не состоялась (ошибка до траты)."""
        if cost_class == "free-tier" or not amount:
            return
        with self._lock:
            self.spent[cost_class] = max(0.0, self.spent.get(cost_class, 0.0) - amount)
            self._save()

    def remaining(self, cost_class: str) -> float:
        cap = self.caps.get(cost_class)
        if cap is None:
            return float("inf")
        with self._lock:
            return cap - self.spent.get(cost_class, 0.0)

    def report(self) -> dict:
        with self._lock:
            return {"caps": dict(self.caps), "spent": dict(self.spent)}
